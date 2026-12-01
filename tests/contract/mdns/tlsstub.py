"""Stand-in for the node's nginx on :443 inside the test container (TEZ-669 contract tests).

Makes a throwaway self-signed EC certificate on first start (kept in <dir>, mode 600), writes its
SPKI pin to <dir>/pin.txt, then completes TLS handshakes on 0.0.0.0:<port> and closes. That is all
sentinel_link needs to read the pin, and all a phone needs to check it. No HTTP, no data.
Runs in the pinned HA image (it ships cryptography):
  python3 tlsstub.py <dir> [port]
"""
import base64
import datetime
import hashlib
import os
import socket
import ssl
import sys
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

d = sys.argv[1]
port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
os.makedirs(d, exist_ok=True)
cert_p, key_p = os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")
if not os.path.exists(cert_p):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sentinel-contract-test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256()))
    fd = os.open(key_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(cert_p, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
cert = x509.load_pem_x509_certificate(open(cert_p, "rb").read())
spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
pin = "sha256/" + base64.b64encode(hashlib.sha256(spki).digest()).decode()
with open(os.path.join(d, "pin.txt"), "w") as f:
    f.write(pin + "\n")
print(f"TLSSTUB pin={pin} port={port}", flush=True)

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert_p, key_p)
srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("::", port))
srv.listen(16)


def handle(c):
    try:
        c.settimeout(5)
        t = ctx.wrap_socket(c, server_side=True)
        t.close()
    except OSError:
        c.close()


while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()

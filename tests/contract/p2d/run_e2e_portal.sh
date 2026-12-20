#!/bin/bash
# TEZ-640 P2-D: tests/e2e_p2d.py through the real portal.py, without a node.
#   tests/contract/p2d/run_e2e_portal.sh <path to tez-sentinel-image stack/portal/portal.py> [HA tag, default 2026.12.1]
# A throwaway HA (this checkout's hub_mgmt + the contract fixtures, incl. a camera-clip and a radio media source) on
# 127.0.0.1:18640, portal.py from the image repo on a unix socket, and a self-signed TLS front on 127.0.0.1:18641 in place
# of the node's nginx. Everything is loopback only and is removed at the end. Not shipped to nodes.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
PORTAL=${1:?usage: run_e2e_portal.sh <portal.py> [HA tag]}
TAG=${2:-2026.12.1}
REF=$(awk -v k="ha-$TAG" '$1==k{print $2}' "$HERE/../mdns/pins.txt")
[ -n "$REF" ] || { echo "no pin for ha-$TAG"; exit 2; }
docker image inspect "$REF" >/dev/null 2>&1 || { echo "image $REF not present (pull it by digest first)"; exit 2; }
HA_N=tez640-p2d-e2e-ha; PT_N=tez640-p2d-e2e-portal
STATE=$(mktemp -d /tmp/tez640-p2d-e2e.XXXXXX)
OUT="$HERE/results"; mkdir -p "$OUT"; LOG="$OUT/e2e-portal-$TAG.txt"
OWNER=p2dadmin; PASS="E2e-$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')-Aa1"
cleanup() {
  docker rm -f "$HA_N" "$PT_N" >/dev/null 2>&1 || true
  docker run --rm --network none -v "$STATE:/s" --entrypoint sh "$REF" -c 'rm -rf /s/*' >/dev/null 2>&1 || true
  rmdir "$STATE" 2>/dev/null || true
}
trap cleanup EXIT
mkdir -p "$STATE/config/custom_components" "$STATE/media/Music" "$STATE/run" "$STATE/tools"
cp "$HERE/configuration.yaml" "$STATE/config/"
cp -r "$ROOT/custom_components/hub_mgmt" "$HERE/fixtures/p2d_clips" "$HERE/fixtures/p2d_radio" "$STATE/config/custom_components/"
head -c 4096 /dev/zero > "$STATE/media/Music/song.mp3"; head -c 2048 /dev/zero > "$STATE/media/clip.mp4"
cp "$PORTAL" "$HERE/portal_front.py" "$HERE/bootstrap_owner.py" "$ROOT/tests/e2e_p2d.py" "$STATE/tools/"
docker rm -f "$HA_N" "$PT_N" >/dev/null 2>&1 || true
docker run -d --name "$HA_N" --network host --restart no -e TZ=Asia/Kolkata -v "$STATE/config:/config" -v "$STATE/media:/media" "$REF" >/dev/null
echo "HA $TAG ($REF) started, state $STATE" | tee "$LOG"
X() { docker run --rm --network host -e TZ=Asia/Kolkata -v "$STATE/tools:/t" -v "$STATE/run:/run/p" "$@"; }
X -e HA_URL=http://127.0.0.1:18640 -e OWNER_USER=$OWNER -e OWNER_PASS="$PASS" --entrypoint python3 "$REF" /t/bootstrap_owner.py | tee -a "$LOG"
docker run --rm --network none -v "$STATE/run:/run/p" --entrypoint python3 "$REF" -c '
import datetime as d, ipaddress as i
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization as s
from cryptography.hazmat.primitives.asymmetric import ec
k = ec.generate_private_key(ec.SECP256R1()); n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]); t = d.datetime.now(d.timezone.utc)
c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number())
     .not_valid_before(t).not_valid_after(t + d.timedelta(days=1))
     .add_extension(x509.SubjectAlternativeName([x509.IPAddress(i.ip_address("127.0.0.1"))]), False).sign(k, hashes.SHA256()))
open("/run/p/k.pem", "wb").write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))
open("/run/p/c.pem", "wb").write(c.public_bytes(s.Encoding.PEM))'
# portal.py and its TLS front share one container (the socket stays inside it)
docker run -d --name "$PT_N" --network host --restart no -e TZ=Asia/Kolkata -e HA_URL=http://127.0.0.1:18640 -e PORTAL_SOCK=/run/p/portal.sock \
  -e COLLECTOR_SOCK=/run/p/none.sock -e CODE_FILE=/run/p/none -v "$STATE/tools:/t" -v "$STATE/run:/run/p" --entrypoint sh "$REF" \
  -c 'python3 /t/portal.py & for i in $(seq 1 50); do [ -S /run/p/portal.sock ] && break; sleep 0.2; done; exec python3 /t/portal_front.py /run/p/portal.sock 18641 /run/p/c.pem /run/p/k.pem' >/dev/null
for _ in $(seq 1 50); do curl -sk -o /dev/null https://127.0.0.1:18641/portal/info && break; sleep 0.3; done
set +e
X -e HA_UI_PASS="$PASS" --entrypoint python3 "$REF" /t/e2e_p2d.py 127.0.0.1:18641 $OWNER 2>&1 | tee -a "$LOG"
RC=${PIPESTATUS[0]}
set -e
docker logs "$PT_N" 2>&1 | grep -vE "login ok|logout" | tail -20 > "$OUT/e2e-portal-log-$TAG.txt" || true
docker logs "$HA_N" > "$OUT/e2e-ha-log-$TAG.txt" 2>&1 || true
grep -E "ERROR|Traceback" "$OUT/e2e-ha-log-$TAG.txt" | grep -v mqtt > "$OUT/e2e-ha-errors-$TAG.txt" || true
echo "HA log errors: $(wc -l < "$OUT/e2e-ha-errors-$TAG.txt") lines" | tee -a "$LOG"
exit $RC

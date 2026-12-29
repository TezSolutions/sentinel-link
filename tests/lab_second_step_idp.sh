#!/usr/bin/env bash
# A live test on a real hub core with the real portal.py, in ONE throwaway container without a way out (internal network).
#   tests/lab_second_step_idp.sh <tez-sentinel-image checkout> [home-assistant image] [test]
# test: e2e_second_step_idp (Google and Apple replace only the password, and "local only" accounts, TEZ-1017, TEZ-1060, TEZ-1068; the default) or e2e_passkeys (TEZ-1018)
set -euo pipefail
IMG="$(cd "${1:?usage: lab_second_step_idp.sh <tez-sentinel-image checkout> [image] [test]}" && pwd)"; HAI="${2:-ghcr.io/home-assistant/home-assistant:2026.12.1}"; TEST="${3:-e2e_second_step_idp}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
NET="${LAB_NAME:-tez-idp-lab}-$$"; docker network create --internal "$NET" >/dev/null; trap 'docker network rm "$NET" >/dev/null 2>&1 || true' EXIT
docker run --rm --name "$NET" --network "$NET" --memory 2g -e TEST="$TEST" -v "$REPO:/r:ro" -v "$IMG:/i:ro" --entrypoint bash "$HAI" -c '
set -e; mkdir -p /c/custom_components /c/tez /t /run/tez-portal; cp -r /r/custom_components/hub_mgmt /r/custom_components/sentinel_link /r/tests/contract/vision/frigate /c/custom_components/; cd /t
python3 /r/tests/e2e_second_step_idp.py --certs /t
cat "$(python3 -c "import certifi;print(certifi.where())")" ca.pem > bundle.pem; export SSL_CERT_FILE=/t/bundle.pem REQUESTS_CA_BUNDLE=/t/bundle.pem
printf "http:\n  use_x_forwarded_for: true\n  trusted_proxies: [127.0.0.1]\nhub_mgmt:\nconfig:\nwebsocket_api:\ncamera:\n  - platform: frigate\n    cameras: [front_door]\n" > /c/configuration.yaml
echo "{\"google_audiences\":[\"lab-web.apps.googleusercontent.com\"],\"jwks_urls\":{\"google\":\"https://127.0.0.1:9443/google\",\"apple\":\"https://127.0.0.1:9443/apple\"}}" > /c/tez/signin.json
python3 -m homeassistant -c /c > /t/ha.log 2>&1 & 
PORTAL_SOCK=/run/tez-portal/portal.sock CODE_FILE=/nonexistent AGENT_SECRET_FILE=/nonexistent python3 /i/stack/portal/portal.py > /t/portal.log 2>&1 &
rc=0; timeout 260 python3 "/r/tests/$TEST.py" || rc=$?
[ $rc = 0 ] || { echo "--- hub log"; grep -vE "custom integration" /t/ha.log | tail -25; echo "--- portal log"; tail -15 /t/portal.log; }
exit $rc'

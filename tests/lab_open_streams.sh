#!/usr/bin/env bash
# Paths of the hub that check an account only once, or never (TEZ-1078), on a real hub core behind the real nginx file of cloud-865, in throwaway
# containers without a way out.  About a minute.
#   tests/lab_open_streams.sh <tez-sentinel-image checkout> [home-assistant image] [nginx image]
set -euo pipefail
IMG="$(cd "${1:?usage: lab_open_streams.sh <tez-sentinel-image checkout> [hub image] [nginx image]}" && pwd)"; HAI="${2:-ghcr.io/home-assistant/home-assistant:2026.12.1}"; NGX="${3:-nginx:alpine}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"; N="tez1078-$$"; D="$(mktemp -d)"; mkdir "$D/conf.d"
docker network create --internal "$N" >/dev/null
trap 'docker rm -f "$N-nginx" "$N" >/dev/null 2>&1 || true; docker network rm "$N" >/dev/null 2>&1 || true; rm -rf "$D"' EXIT
docker run -d --name "$N" --network "$N" --memory 2g -v "$REPO:/r:ro" -v "$IMG:/i:ro" -v "$D:/n" --entrypoint sleep "$HAI" 900 >/dev/null
docker exec "$N" bash -c '
set -e; C=/s/HA/config; mkdir -p $C/custom_components $C/.storage /t; cp -r /r/custom_components/hub_mgmt /r/tests/contract/open_streams/lab_cam /i/stack/HA/config/custom_components/ingress $C/custom_components/
cat > $C/configuration.yaml <<Y
http:
  use_x_forwarded_for: true
  trusted_proxies: [127.0.0.1]
frontend:
config:
stream:
hub_mgmt:
camera:
  - platform: lab_cam
ingress:
  frigate:
    work_mode: ingress
    url: http://127.0.0.1:5000
  music:
    work_mode: ingress
    url: http://127.0.0.1:8095
Y
python3 /i/provision/tez-admin-dash sync /s; python3 /r/tests/e2e_open_streams.py --setup'
docker run -d --name "$N-nginx" --network "container:$N" --memory 128m -v "$D:/n:ro" -v "$D/conf.d:/etc/nginx/conf.d:ro" "$NGX" >/dev/null
docker exec "$N" bash -c '
hub() { python3 -m homeassistant -c /s/HA/config >> /t/ha.log 2>&1 & H=$!; }
rc=0; hub; timeout 240 python3 /r/tests/e2e_open_streams.py || rc=$?
[ $rc = 3 ] || { kill $H; wait $H || true; hub; timeout 60 python3 /r/tests/e2e_open_streams.py --restarted || rc=1; }
[ $rc = 0 ] || { echo "--- hub log"; grep -vE "custom integration" /t/ha.log | tail -30; }
exit $rc' || { rc=$?; docker logs "$N-nginx" 2>&1 | grep -E "emerg|error" | tail -5; exit $rc; }

#!/usr/bin/env bash
# A home owner against a disabled administrator and a disabled Tez support account (TEZ-1083), and an administrator against the support
# account's sign-in through the Link API (TEZ-1085), on a real hub core in ONE throwaway container without network.
#   tests/lab_disabled_admin.sh [home-assistant image] [sentinel-link checkout whose custom_components run, default this one]
set -euo pipefail
HAI="${1:-ghcr.io/home-assistant/home-assistant:2026.12.1}"; REPO="$(cd "$(dirname "$0")/.." && pwd)"; HUB="$(cd "${2:-$REPO}" && pwd)"
docker run --rm --name "tez1083-$$" --network none --memory 2g -v "$REPO/tests:/tests:ro" -v "$HUB/custom_components:/cc:ro" -e PYTHONDONTWRITEBYTECODE=1 --entrypoint bash "$HAI" -c '
set -e; mkdir -p /c/custom_components /s; chmod 700 /s; cp -r /cc/hub_mgmt /cc/sentinel_link /c/custom_components/; export GW_STATE=/s
conf(){ printf "http:\n  server_host: 127.0.0.1\nconfig:\nwebsocket_api:\nperson:\nmobile_app:\nhub_mgmt:\n%s" "$1" > /c/configuration.yaml; }
hub(){ python3 -m homeassistant -c /c >> /s/ha.log 2>&1 & H=$!; }
conf ""; hub; timeout 150 python3 /tests/e2e_disabled_admin.py seed
kill $H; wait $H || true                # the support account is named in the configuration only
conf "  superadmins: [\"$(cat /s/vendor_id)\"]
"; hub; rc=0; timeout 150 python3 /tests/e2e_disabled_admin.py check || rc=$?
[ $rc = 0 ] || { echo "--- hub log"; grep -E "ERROR|Traceback" /s/ha.log | grep -v mqtt | tail -15; }
exit $rc'

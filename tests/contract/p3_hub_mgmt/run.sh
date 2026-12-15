#!/usr/bin/env bash
# Contract run for hub_mgmt 0.15.0 + gateway 1.1 data (TEZ-670 P3, TEZ-673): a throwaway hub core (HA_IMAGE, default the
# pinned 2026.12.1) with no network, this branch's hub_mgmt, the link command map, the Tez templates placed where the image
# payload puts them, and a migration corpus. check.py drives the P3 commands as owner, installer, homeowner and a plain
# user. Nothing outside the temp dir is touched.
#   tests/contract/p3_hub_mgmt/run.sh            -> prints PASS/FAIL lines, exit 0 when all pass
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../../.." && pwd)
IMG=${HA_IMAGE:-ghcr.io/home-assistant/home-assistant:2026.12.1}
NAME=tez-p3-contract-$$; TMP=$(mktemp -d)
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; docker run --rm --network none -v "$TMP:/t" --entrypoint rm "$IMG" -rf /t/config >/dev/null 2>&1 || true; rm -rf "$TMP"; }
trap cleanup EXIT
cp -r "$HERE/config" "$TMP/config"; mkdir -p "$TMP/config/custom_components/sentinel_link/api" "$TMP/config/blueprints/automation"
cp -r "$REPO/custom_components/hub_mgmt" "$TMP/config/custom_components/hub_mgmt"
cp "$REPO/custom_components/sentinel_link/api/commands.py" "$TMP/config/custom_components/sentinel_link/api/commands.py"
cp -r "$REPO/custom_components/hub_mgmt/templates/sentinel" "$TMP/config/blueprints/automation/sentinel"
docker run -d --name "$NAME" --network none -v "$TMP/config:/config" -v "$HERE:/contract:ro" "$IMG" >/dev/null
for _ in $(seq 1 150); do
  docker exec "$NAME" python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8123/api/onboarding',timeout=2)" >/dev/null 2>&1 && break; sleep 2
done
sleep 5
rc=0; docker exec "$NAME" python3 /contract/check.py || rc=$?
docker exec "$NAME" sh -c "grep -E 'ERROR.*(hub_mgmt|automation|script|blueprint)' /config/home-assistant.log | grep -v 'homeassistant/motion_light.yaml' | head -20" || true
docker exec "$NAME" sh -c "grep -A12 'run changes query failed' /config/home-assistant.log | head -30" || true
docker exec "$NAME" python3 -c "import homeassistant.const as c;print('hub core', c.__version__)"
exit $rc

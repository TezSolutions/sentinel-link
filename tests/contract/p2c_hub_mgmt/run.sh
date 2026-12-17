#!/usr/bin/env bash
# Contract run for hub_mgmt (TEZ-636 P2-C): a throwaway hub core (HA_IMAGE, default the pinned 2026.12.1) with no network,
# this branch's hub_mgmt, stub integrations that create discoveries, seeded dashboards; check.py drives every new command
# as owner, installer, homeowner and a plain user. Nothing outside the temp dir is touched.
#   tests/contract/p2c_hub_mgmt/run.sh            -> prints PASS/FAIL lines, exit 0 when all pass
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../../.." && pwd)
IMG=${HA_IMAGE:-ghcr.io/home-assistant/home-assistant:2026.12.1}
NAME=tez-p2c-contract-$$; TMP=$(mktemp -d)
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; docker run --rm --network none -v "$TMP:/t" --entrypoint rm "$IMG" -rf /t/config >/dev/null 2>&1 || true; rm -rf "$TMP"; }
trap cleanup EXIT
cp -r "$HERE/config" "$TMP/config"; cp -r "$REPO/custom_components/hub_mgmt" "$TMP/config/custom_components/hub_mgmt"
# the command gate only (no sentinel_link integration): Home tiles get the same commands as on a node
mkdir -p "$TMP/config/custom_components/sentinel_link/api"; cp "$REPO/custom_components/sentinel_link/api/commands.py" "$TMP/config/custom_components/sentinel_link/api/"
docker run -d --name "$NAME" --network none -v "$TMP/config:/config" -v "$HERE:/contract:ro" "$IMG" >/dev/null
for _ in $(seq 1 120); do
  docker exec "$NAME" python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8123/api/onboarding',timeout=2)" >/dev/null 2>&1 && break; sleep 2
done
sleep 8   # discoveries are seeded on "started"
docker exec "$NAME" python3 /contract/check.py; rc=$?
docker exec "$NAME" sh -c "grep -E 'ERROR.*(hub_mgmt|contract)' /config/home-assistant.log | grep -v mqtt | head -20" || true
docker exec "$NAME" python3 -c "import homeassistant.const as c;print('hub core', c.__version__)"
exit $rc

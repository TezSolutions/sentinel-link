#!/usr/bin/env bash
# TEZ-660: hub_mgmt/vision_scope contract run on a throwaway core from the pinned HA image (no network, removed at the end).
#   tests/contract/vision/run.sh [ha-version]        default 2026.12.1; HA_IMAGE=<image ref> for another one
set -euo pipefail
VER="${1:-2026.12.1}"
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$HERE/../../.." && pwd)"
WORK="$(mktemp -d)"; NAME="tez660-vscope-$$"
IMG="${HA_IMAGE:-ghcr.io/home-assistant/home-assistant:$VER}"
cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  # files written by the core belong to root: remove them from a throwaway container of the same image
  docker run --rm --network none -v "$WORK:/w" --entrypoint sh "$IMG" -c 'rm -rf /w/config /w/gw /w/tests' >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
mkdir -p "$WORK/config/custom_components" "$WORK/gw/state"
cp "$HERE/configuration.yaml" "$WORK/config/"
echo "[]" > "$WORK/config/automations.yaml"
cp -r "$REPO/custom_components/hub_mgmt" "$REPO/custom_components/sentinel_link" "$HERE/frigate" "$WORK/config/custom_components/"
cp -r "$REPO/tests" "$WORK/tests"
docker run -d --name "$NAME" --network none -v "$WORK/config:/config" -v "$WORK/tests:/tests:ro" -v "$WORK/gw:/gw" \
  "$IMG" >/dev/null
echo "core $VER starting in $NAME"
docker exec -d "$NAME" python3 /tests/contract/vision/fake_broker.py
rc=0
docker exec -e HUB_URL=http://127.0.0.1:8123 -e GW_STATE=/gw/state "$NAME" python3 /tests/e2e_vision_scope.py || rc=$?
if [ "$rc" != 0 ]; then docker exec "$NAME" sh -c 'grep -iE "error|exception" /config/home-assistant.log | grep -iE "hub_mgmt|sentinel_link|frigate" | tail -20' || true; fi
exit "$rc"

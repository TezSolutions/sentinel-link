#!/bin/bash
# TEZ-640 P2-D contract run: hub_mgmt (this checkout) on a throwaway HA container, loopback only.
#   tests/contract/p2d/run_contract.sh [HA tag, default 2026.12.1]      env: PY (python with aiohttp), KEEP=1 keeps the state dir
# PY must be able to read $STATE/config/.storage (the hub writes it as root): the maps_setting checks read hub_mgmt.maps there.
# HA images are pinned by digest in ../mdns/pins.txt. The container uses host networking but HA binds 127.0.0.1:18640
# and loads no discovery, cloud or default_config members, so nothing is announced on the LAN and nothing calls out.
# Not shipped to nodes (tools/sync-regression.sh drops tests/contract).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
TAG=${1:-2026.12.1}
PY=${PY:-python3}
REF=$(awk -v k="ha-$TAG" '$1==k{print $2}' "$HERE/../mdns/pins.txt")
[ -n "$REF" ] || { echo "no pin for ha-$TAG in ../mdns/pins.txt"; exit 2; }
docker image inspect "$REF" >/dev/null 2>&1 || { echo "image $REF not present (pull it by digest first)"; exit 2; }
NAME=tez640-p2d-contract
STATE=$(mktemp -d /tmp/tez640-p2d.XXXXXX)
OUT="$HERE/results"; mkdir -p "$OUT"; LOG="$OUT/contract-$TAG.txt"
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; [ "${KEEP:-0}" = 1 ] || docker run --rm --network none -v "$STATE:/s" --entrypoint sh "$REF" -c 'rm -rf /s/*' >/dev/null 2>&1; [ "${KEEP:-0}" = 1 ] || rmdir "$STATE" 2>/dev/null || true; }
trap cleanup EXIT
mkdir -p "$STATE/config/custom_components" "$STATE/media/Music"
cp "$HERE/configuration.yaml" "$STATE/config/"
cp -r "$ROOT/custom_components/hub_mgmt" "$HERE/fixtures/p2d_clips" "$HERE/fixtures/p2d_radio" "$STATE/config/custom_components/"
head -c 4096 /dev/zero > "$STATE/media/Music/song.mp3"; head -c 2048 /dev/zero > "$STATE/media/clip.mp4"
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --network host --restart no -e TZ=Asia/Kolkata \
  -v "$STATE/config:/config" -v "$STATE/media:/media" "$REF" >/dev/null
echo "HA $TAG ($REF) started, state $STATE" | tee "$LOG"
set +e
HA_URL=http://127.0.0.1:18640 HA_STORAGE_DIR="$STATE/config/.storage" "$PY" "$HERE/p2d_contract.py" 2>&1 | tee -a "$LOG"
RC=${PIPESTATUS[0]}
set -e
docker logs "$NAME" 2>&1 | grep -E "ERROR|Traceback|hub_mgmt" | grep -v "mqtt" > "$OUT/ha-errors-$TAG.txt" || true
echo "HA log errors: $(wc -l < "$OUT/ha-errors-$TAG.txt") lines -> $OUT/ha-errors-$TAG.txt" | tee -a "$LOG"
exit $RC

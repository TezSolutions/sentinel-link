#!/usr/bin/env bash
# Sentinel regression suite: unit tests, then every end-to-end suite against ONE node, paced to stay under the login rate limit.
#   tests/run_all.sh <node-host> [admin-user] [--quick] [--net]
# Needs: python3 venv with pytest aiohttp pyotp pyyaml pillow (REGRESSION_PY, default python3), HA_UI_PASS in the environment (admin password),
# and SSH key login to the node (the hub core is loopback-only: run_all.sh tunnels to it and sets HUB_URL).
# Safe by design: throwaway users and virtual switches only, never real devices; a real restore/restart is never run.
# --quick: unit tests only.  --net: also run a real network apply/revert (keeps the IP; use only with physical access).
#
# Status updates (optional, off unless a target is given):
#   NOTIFY_TO=whatsapp          send through `hermes send --to <target>` ("whatsapp" = home chat; or whatsapp:+91..., telegram:..., email)
#   NOTIFY_CMD='my-sender'      alternative: any command that reads the message from stdin
#   HEARTBEAT=300               seconds between "still running" messages while one suite is long (0 = off)
#   Messages: start, one line per finished suite, an immediate alert with the FAIL lines on any failure, a heartbeat, final summary.
#   A failing sender never fails the run.
set -u
HOST=${1:?usage: run_all.sh <node-host> [admin-user] [--quick] [--net]}; ADMIN=${2:-admin}; shift 2 2>/dev/null || shift $#
PY=${REGRESSION_PY:-python3}; cd "$(dirname "$0")/.."; PAUSE=${PAUSE:-65}; HEARTBEAT=${HEARTBEAT:-300}; FAIL=0; QUICK=0; NET=0
for a in "$@"; do [ "$a" = --quick ] && QUICK=1; [ "$a" = --net ] && NET=1; done

notify() {  # notify "message"
  [ -n "${NOTIFY_CMD:-}" ] || [ -n "${NOTIFY_TO:-}" ] || return 0
  if [ -n "${NOTIFY_CMD:-}" ]; then printf '%s\n' "$1" | timeout 60 sh -c "$NOTIFY_CMD" >/dev/null 2>&1 || true
  else timeout 60 hermes send -q --to "$NOTIFY_TO" "$1" >/dev/null 2>&1 || true; fi
}
eta() {  # eta <steps-done> <total>: average time per finished step x steps left
  local d=$1 t=$2 el=$(( $(date +%s) - T0 )); [ "$d" -ge "$t" ] && return 0
  local left=$(( (el / d) * (t - d) )); printf 'ETA %s (~%s IST)' "$(fmt $left)" "$(TZ=Asia/Kolkata date -d "@$(( $(date +%s) + left ))" +%H:%M)"
}
fmt() { printf '%dm%02ds' $(($1/60)) $(($1%60)); }
T0=$(date +%s); NODE="$HOST"
NETFLAG="--no-net-apply"; [ $NET = 1 ] && NETFLAG=""
SUITES=("e2e_users.py" "e2e_integrations.py $NETFLAG" "e2e_areas.py" "e2e_devices.py" "e2e_scenes.py" "e2e_p2d.py" "e2e_system.py" "e2e_backup.py" "e2e_setup.py" "e2e_superadmin.py" "e2e_linkapi_users.py" "e2e_limited_users.py" "e2e_logins.py" "e2e_second_step.py" "e2e_removed_person.py" "e2e_local_only.py" "e2e_activity.py" "e2e_cloud.py" "e2e_portal.py" "e2e_linkapi.py")
TOTAL=$(( ${#SUITES[@]} + 1 )); [ $QUICK = 1 ] && TOTAL=1
SUMMARY=""; DONE=0
notify "Regression started on $NODE: $TOTAL step(s), about $(( QUICK==1 ? 1 : (${#SUITES[@]} * (PAUSE + 40)) / 60 )) min, ETA ~$(TZ=Asia/Kolkata date -d "@$(( T0 + ${#SUITES[@]} * (PAUSE + 40) ))" +%H:%M) IST."

echo "== unit tests"; U0=$(date +%s); UOUT=$($PY -m pytest tests -q 2>&1 | tail -1); echo "$UOUT"
DONE=1
if echo "$UOUT" | grep -qE "failed|error"; then FAIL=1; notify "FAILED [1/$TOTAL] unit tests on $NODE: $UOUT"; else SUMMARY="unit: $UOUT"; notify "[1/$TOTAL] unit tests OK: $UOUT - ran $(fmt $(( $(date +%s) - U0 ))), est. total $(fmt $(( (${#SUITES[@]} * (PAUSE + 40)) + 5 ))) (finish ~$(TZ=Asia/Kolkata date -d "@$(( T0 + ${#SUITES[@]} * (PAUSE + 40) + 5 ))" +%H:%M) IST)"; fi
if [ $QUICK = 1 ]; then
  [ $FAIL = 0 ] && notify "Regression ALL GREEN on $NODE ($(fmt $(( $(date +%s) - T0 ))))" || notify "REGRESSION FAILED on $NODE"
  exit $FAIL
fi
[ -z "${HA_UI_PASS:-}" ] && echo "HA_UI_PASS not set: e2e suites need the admin password" >&2 && notify "Regression aborted on $NODE: HA_UI_PASS not set" && exit 2

# The hub core listens on 127.0.0.1:8123 only (TEZ-640 P1-1), so management calls go through an SSH tunnel to the node's loopback
# (key login, like e2e_cloud.py). Set HUB_URL yourself to skip it (an older node that still answers on :8123: HUB_URL=http://<node>:8123).
# HUB_SSH overrides the SSH target (default tez-admin@<node-host>).
TUN=""
if [ -z "${HUB_URL:-}" ]; then
  HPORT=${HUB_TUNNEL_PORT:-$(( 20000 + RANDOM % 20000 ))}
  ssh -o BatchMode=yes -o ExitOnForwardFailure=yes -o ConnectTimeout=10 -N -L "127.0.0.1:$HPORT:127.0.0.1:8123" "${HUB_SSH:-tez-admin@$HOST}" &
  TUN=$!; trap '[ -n "$TUN" ] && kill "$TUN" 2>/dev/null' EXIT
  for _ in $(seq 1 30); do $PY -c "import socket,sys; socket.create_connection(('127.0.0.1', $HPORT), 1)" 2>/dev/null && break; sleep 0.5; done
  kill -0 "$TUN" 2>/dev/null || { echo "SSH tunnel to the hub core failed (${HUB_SSH:-tez-admin@$HOST})" >&2; notify "Regression aborted on $NODE: no SSH tunnel to the hub core"; exit 2; }
  export HUB_URL="http://127.0.0.1:$HPORT"
  echo "hub core via SSH tunnel to ${HUB_SSH:-tez-admin@$HOST} loopback ($HUB_URL)"
fi

for t in "${SUITES[@]}"; do
  set -- $t; f=$1; shift; extra="$*"
  case "$f" in e2e_linkapi.py|e2e_cloud.py) extra="https";; esac
  name=${f#e2e_}; name=${name%.py}; DONE=$((DONE+1))
  echo "== $f"; P0=$(date +%s); sleep "$PAUSE"
  S0=$(date +%s); PAUSED=$(( S0 - P0 ))
  if [ "$HEARTBEAT" -gt 0 ] 2>/dev/null && { [ -n "${NOTIFY_CMD:-}" ] || [ -n "${NOTIFY_TO:-}" ]; }; then
    ( while sleep "$HEARTBEAT"; do notify "...still running: $name ($DONE/$TOTAL), $(fmt $(( $(date +%s) - S0 ))) in this suite, $(fmt $(( $(date +%s) - T0 ))) elapsed, $(eta $((DONE-1)) $TOTAL)"; done ) &
    HB=$!
  else HB=""; fi
  out=$(timeout 600 $PY tests/$f "$HOST" "$ADMIN" $extra 2>&1); rc=$?
  [ -n "$HB" ] && kill "$HB" 2>/dev/null && wait "$HB" 2>/dev/null
  echo "$out" | grep -E "FAIL|passed|Traceback"
  res=$(echo "$out" | grep -E "^[0-9]+/[0-9]+ passed" | tail -1)
  if [ -n "$res" ] && ! echo "$out" | grep -qE "^FAIL|Traceback" && [ $rc = 0 ]; then
    SUMMARY="$SUMMARY, $name $res"; notify "[$DONE/$TOTAL] $name OK: $res - ran $(fmt $(( $(date +%s) - S0 ))) + $(fmt $PAUSED) pause, $(fmt $(( $(date +%s) - T0 ))) elapsed$([ $DONE -lt $TOTAL ] && echo ", $(eta $DONE $TOTAL)")"
  else
    FAIL=1; bad=$(echo "$out" | grep -E "^FAIL|Traceback|Error" | head -6 | cut -c1-160)
    SUMMARY="$SUMMARY, $name FAILED"; notify "FAILED [$DONE/$TOTAL] $name on $NODE after $(fmt $(( $(date +%s) - S0 ))) (exit $rc, $(fmt $(( $(date +%s) - T0 ))) elapsed):
${bad:-no result line, see run log}"
  fi
done
if [ $FAIL = 0 ]; then echo "ALL GREEN"; notify "Regression ALL GREEN on $NODE in $(fmt $(( $(date +%s) - T0 ))): ${SUMMARY#, }"
else echo "REGRESSION FAILED"; notify "REGRESSION FAILED on $NODE after $(fmt $(( $(date +%s) - T0 ))): ${SUMMARY#, }"; fi
exit $FAIL

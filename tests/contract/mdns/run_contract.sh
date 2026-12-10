#!/usr/bin/env bash
# TEZ-669 mDNS contract tests: one capture run, driven from a LAN host (the control host), in tmux.
#   run_contract.sh bundle                         build the bundle from this checkout and push it into the container
#   run_contract.sh run <name> <cfg> <tag> <first|cap> [secs]
#        first: a NEW config dir (shim on disk before the very first start) and its first start, captured
#        cap:   a restart of an existing config dir on <tag> (an upgrade when <tag> is newer than the last run)
#   run_contract.sh eval <name>
# Steps run on tez-demo through herdr (space p1, tab p1-2: run pane, log pane). Results: ./results/<name>.
# The LAN roles (listen, fake devices, phone-style browse) need a host on the node's LAN. By default that is this
# host. When the runner is off the LAN (e.g. a cloud control host), set P1MDNS_LAN_PEER=<lxd container on tez-demo
# with a NIC on the same macvlan> (e.g. tez640-p1-cred) and they run there instead, over ssh.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
RES=${RESULTS:-$here/results}
RUNP=${P1MDNS_RUN_PANE:?set P1MDNS_RUN_PANE (herdr pane id of p1 > p1-2 > run; read it with herdr pane list)}
LOGP=${P1MDNS_LOG_PANE:?set P1MDNS_LOG_PANE (p1 > p1-2 > log)}
HOST=${TEZ_DEMO_SSH:-sentinel-mz6pe8}
CT=${P1MDNS_CT:-tez640-p1-mdns}
H() { HOME=/home/tez-admin herdr --machine tez-demo "$@"; }
job() {  # job <pane> <space-pane> <id> <timeout ms> <step> [args]  -> prints the job log path
  local pane=$1 sp=$2 id=$3 to=$4; shift 4
  H pane run "$pane" "TEZ640_JOB=$id ~/tez-640/bin/run p1 $sp $*" >/dev/null
  H pane wait-output "$pane" --match "TEZ640 DONE job=$id " --timeout "$to" >/dev/null || echo "WAIT TIMEOUT $id" >&2
  H pane read "$pane" --source recent-unwrapped --lines 400 | grep -o "TEZ640 DONE job=$id exit=[0-9]* log=[^ ]*" | tail -1 | sed 's/.*log=//'
}
fetch() { ssh -o BatchMode=yes "$HOST" "cat '$1'"; }
PEER=${P1MDNS_LAN_PEER:-}
lanpy() {  # lanpy <mdnswatch args...>: run mdnswatch.py on the LAN host (this host, or the peer container)
  if [ -z "$PEER" ]; then python3 -I "$here/mdnswatch.py" "$@"; return; fi
  ssh -n -o BatchMode=yes "$HOST" "lxc exec $PEER --env MDNS_NODE_V4=$MDNS_NODE_V4 --env MDNS_NODE_V6=$MDNS_NODE_V6 --env MDNS_IFACE=$MDNS_IFACE -- python3 -I /root/mdnswatch.py $(printf '%q ' "$@")"
}
stamp() { date -u +%Y%m%dT%H%M%S; }

case "${1:-}" in
bundle)
  b=$(mktemp -d)
  mkdir -p "$b/tools" "$b/src/custom_components"
  cp "$here"/{ha.py,mdnswatch.py,tlsstub.py,shimcheck.py} "$b/tools/"
  cp "$here"/{compose.yaml,mosquitto.conf,configuration.yaml,pins.txt} "$b/"
  cp -a "$repo/custom_components/zeroconf" "$repo/custom_components/sentinel_link" "$b/src/custom_components/"
  find "$b" -name __pycache__ -prune -exec rm -rf {} +
  rm -rf "$b/src/custom_components/sentinel_link/graphify-out"
  echo "sentinel-link $(git -C "$repo" rev-parse --abbrev-ref HEAD) $(git -C "$repo" rev-parse --short HEAD)$(git -C "$repo" diff --quiet HEAD -- custom_components tests/contract || echo '+dirty')" > "$b/src/REV"
  cat "$b/src/REV"
  ssh -o BatchMode=yes "$HOST" 'rm -rf ~/tez-640/work/p1/p1-2/bundle.new && mkdir -p ~/tez-640/work/p1/p1-2/bundle.new'
  tar -C "$b" -cf - . | ssh -o BatchMode=yes "$HOST" 'tar -x -C ~/tez-640/work/p1/p1-2/bundle.new && rm -rf ~/tez-640/work/p1/p1-2/bundle && mv ~/tez-640/work/p1/p1-2/bundle.new ~/tez-640/work/p1/p1-2/bundle'
  for s in p1mdns-run p1mdns-sniff p1mdns-pull p1mdns-create; do
    scp -q "$here/tez-demo/$s" "$HOST:tez-640/steps/$s.new" && ssh -o BatchMode=yes "$HOST" "chmod +x ~/tez-640/steps/$s.new && mv ~/tez-640/steps/$s.new ~/tez-640/steps/$s"
  done
  rm -rf "$b"
  l=$(job "$RUNP" p1-2 "p1mdns-push-$(stamp)" 120000 p1mdns-run push); fetch "$l" | tail -8
  ;;
run)
  name=${2:?name}; cfg=${3:?cfg}; tag=${4:?tag}; mode=${5:?first|cap}; secs=${6:-200}
  out="$RES/$name"; mkdir -p "$out"
  v4=$(ssh -o BatchMode=yes "$HOST" "lxc exec $CT -- ip -4 -o addr show eth0" | awk '{print $4}' | cut -d/ -f1 | head -1)
  v6=$(ssh -o BatchMode=yes "$HOST" "lxc exec $CT -- ip -6 -o addr show eth0 scope link" | awk '{print $4}' | cut -d/ -f1 | head -1)
  export MDNS_NODE_V4=$v4 MDNS_NODE_V6=$v6 MDNS_IFACE=${MDNS_IFACE:-eth0}
  echo "RUN START $name cfg=$cfg tag=$tag mode=$mode node=$v4 lan=${PEER:-this host} $(date -u +%T)"
  if [ -n "$PEER" ]; then
    ssh -o BatchMode=yes "$HOST" "lxc exec $PEER -- sh -c 'cat > /root/mdnswatch.py'" < "$here/mdnswatch.py"
    lj=/root/listen-$name.jsonl
  else
    lj=$out/listen-$name.jsonl
  fi
  l=$(job "$RUNP" p1-2 "p1m-stop-$name-$(stamp)" 180000 p1mdns-run stop); fetch "$l" > "$out/stop-$name.txt"
  if [ "$mode" = first ]; then
    l=$(job "$RUNP" p1-2 "p1m-new-$name-$(stamp)" 120000 p1mdns-run new "$cfg"); fetch "$l" > "$out/new-$name.txt"
  fi
  l=$(job "$RUNP" p1-2 "p1m-shim-$name-$(stamp)" 300000 p1mdns-run shimcheck "$cfg" "$tag"); fetch "$l" > "$out/shim-$name.txt"
  grep SHIMCHECK "$out/shim-$name.txt" || true
  sid="p1m-sniff-$name-$(stamp)"
  H pane run "$LOGP" "TEZ640_JOB=$sid ~/tez-640/bin/run p1 p1-2log p1mdns-sniff $((secs + 120)) $name" >/dev/null
  lanpy listen "$((secs + 100))" "$lj" "TEZ669 contract" "Sentinel" > "$out/listenlog-$name.txt" 2>&1 &
  lp=$!
  lanpy fake "$v4" "$((secs + 60))" > "$out/fake-$name.txt" 2>&1 &
  fp=$!
  sleep 3
  rid="p1m-$mode-$name-$(stamp)"
  H pane run "$RUNP" "TEZ640_JOB=$rid ~/tez-640/bin/run p1 p1-2 p1mdns-run $mode $cfg $tag $secs" >/dev/null
  # phone-style browses while HA runs: after about 90 s, 150 s and at the end of the window
  for at in 90 150; do
    sleep $(( at - ${prev:-0} )); prev=$at
    lanpy browse "TEZ669 contract" "Sentinel $(ssh -o BatchMode=yes "$HOST" "lxc exec $CT -- hostname")" 4 > "$out/browse-$name-$at.txt" 2>&1
  done
  H pane wait-output "$RUNP" --match "TEZ640 DONE job=$rid " --timeout 900000 >/dev/null
  lanpy browse "TEZ669 contract" "Sentinel $(ssh -o BatchMode=yes "$HOST" "lxc exec $CT -- hostname")" 4 > "$out/browse-$name-end.txt" 2>&1
  l=$(H pane read "$RUNP" --source recent-unwrapped --lines 400 | grep -o "TEZ640 DONE job=$rid exit=[0-9]* log=[^ ]*" | tail -1 | sed 's/.*log=//')
  fetch "$l" > "$out/run-$name.txt"
  wait $lp $fp
  [ -n "$PEER" ] && ssh -o BatchMode=yes "$HOST" "lxc exec $PEER -- cat $lj" > "$out/listen-$name.jsonl"
  H pane wait-output "$LOGP" --match "TEZ640 DONE job=$sid " --timeout 600000 >/dev/null
  ssh -o BatchMode=yes "$HOST" "cat ~/tez-640/work/p1/p1-2/results/sniff-$name.jsonl" > "$out/sniff-$name.jsonl"
  python3 -I "$here/contract.py" "$out" "$name" | tee "$out/contract-$name.txt"
  echo "RUN DONE $name $(date -u +%T)"
  ;;
eval)
  python3 -I "$here/contract.py" "$RES/${2:?name}" "$2"
  ;;
*)
  sed -n '2,9p' "$0"; exit 2 ;;
esac

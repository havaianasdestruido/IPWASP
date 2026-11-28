#!/usr/bin/env bash
# IPWASP scan helper. Usage: scripts/ipwasp.sh <plan|scan|merge>
#
# plan   env: START END MAX_SHARDS          -> prints matrix JSON (to $GITHUB_OUTPUT if set)
# scan   env: TARGETS PORTS RATE SHARD_ID   -> writes shard-$SHARD_ID.txt
# merge  (reads shards/*.txt)               -> appends to out/by_ip/<ip>/results.jsonl
#
# Debug locally, e.g.:  START=1.1.1.1 END=1.1.2.4 MAX_SHARDS=4 bash scripts/ipwasp.sh plan
set -euo pipefail

plan() {
  : "${START:?}" "${END:?}" "${MAX_SHARDS:=20}"
  python3 - <<'PY'
import ipaddress, json, os

start = ipaddress.ip_address(os.environ["START"])
end = ipaddress.ip_address(os.environ["END"])
if start.version != 4 or end.version != 4 or start > end:
    raise SystemExit("Invalid IPv4 range")

total = int(end) - int(start) + 1
#if total > 2**20:  # safety cap: ~1M addresses per run
    #raise SystemExit(f"Range too large ({total} IPs), max is {2**20}")

# Range -> CIDRs -> pieces of at most /22 (1024 IPs)
pieces = []
for net in ipaddress.summarize_address_range(start, end):
    if net.prefixlen < 22:
        pieces += [str(s) for s in net.subnets(new_prefix=22)]
    else:
        pieces.append(str(net))

n = max(1, min(int(os.environ["MAX_SHARDS"]), 256, len(pieces)))
shards = [{"id": i, "targets": ",".join(pieces[i::n])} for i in range(n)]

with open(os.environ.get("GITHUB_OUTPUT", "/dev/stdout"), "a") as f:
    f.write("matrix=" + json.dumps({"include": shards}) + "\n")
print(f"{total} IPs -> {len(pieces)} blocks -> {n} shards")
PY
}

scan() {
  : "${TARGETS:?}" "${PORTS:?}" "${RATE:=1000}" "${SHARD_ID:?}"
  [ -f exclude.txt ] || : > exclude.txt   # opt-out list; empty if the repo has none
  sudo masscan "$TARGETS" -p"$PORTS" \
    --rate "$RATE" --wait 10 \
    --excludefile exclude.txt \
    -oL "shard-${SHARD_ID}.txt"
}

merge() {
  python3 - <<'PY'
import glob, json, os, datetime, collections

hosts = collections.defaultdict(list)
for path in glob.glob("shards/*.txt"):
    for line in open(path):
        # format: open tcp 80 1.2.3.4 1700000000
        p = line.split()
        if len(p) >= 5 and p[0] == "open":
            hosts[p[3]].append((int(p[2]), p[1]))

ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
for ip, ports in hosts.items():
    d = f"out/by_ip/{ip}"
    os.makedirs(d, exist_ok=True)
    with open(f"{d}/results.jsonl", "a") as f:  # append = scan history
        for port, proto in sorted(set(ports)):
            f.write(json.dumps({"ip": ip, "port": port, "proto": proto, "scanned_at": ts}) + "\n")
print(f"{len(hosts)} responsive hosts written to out/by_ip/")
PY
}

case "${1:-}" in
  plan|scan|merge) "$1" ;;
  *) echo "usage: $0 <plan|scan|merge>" >&2; exit 2 ;;
esac

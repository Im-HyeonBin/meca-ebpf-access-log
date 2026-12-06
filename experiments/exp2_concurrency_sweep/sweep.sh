#!/usr/bin/env bash
# =============================================================================
# Experiment 2: concurrency sweep (checks the low-load average overhead figure under higher load)
# -----------------------------------------------------------------------------
# Purpose: the headline overhead in the paper is an average at wrk 2t/10c (roughly unsaturated). Raise the connection
#       count in steps and measure p50/p95/p99 tail latency and throughput with MECA OFF and ON.
#       Also collect the event-loss counter when the MECA eBPF map saturates (lost event = missing access record).
#
# Where to run: on the load generator (EC2, directly connected to OpenEMR east-west)
# Prerequisites:
#   - Install wrk:  sudo apt-get install -y wrk   (or build from source)
#   - Set TARGET to a representative L7 endpoint reached after OpenEMR login
#   - Run once with the MECA agent OFF and once ON (the MODE variable below)
#
# Usage:
#   MODE=off ./sweep.sh          # 1) baseline without MECA
#   MODE=on  ./sweep.sh          # 2) with MECA
#   Then:   python3 parse_wrk.py results_off results_on
# =============================================================================
set -euo pipefail

TARGET="${TARGET:-http://10.0.1.20/interface/main/main_screen.php}"   # <- replace with your real endpoint
DURATION="${DURATION:-30s}"
THREADS="${THREADS:-4}"
MODE="${MODE:-off}"                      # off | on
CONNS_LIST="${CONNS_LIST:-10 25 50 100 200 400 800}"   # connection sweep
OUTDIR="results_${MODE}"

mkdir -p "$OUTDIR"
echo "== MECA sweep (MODE=$MODE) target=$TARGET dur=$DURATION threads=$THREADS =="

# (With MECA ON) record the starting value of the map-loss counter, assuming the agent exposes a drop count.
# Replace the metric name to match your agent implementation, e.g. bpftool map dump name meca_drops
read_drops() {
  if [ "$MODE" = "on" ] && command -v bpftool >/dev/null 2>&1; then
    sudo bpftool map dump name meca_drops 2>/dev/null | awk '/value/{s+=$NF} END{print s+0}'
  else echo 0; fi
}

for C in $CONNS_LIST; do
  d0=$(read_drops)
  echo "-- conns=$C --"
  # --latency prints the p50/p90/p99 distribution
  wrk -t"$THREADS" -c"$C" -d"$DURATION" --latency "$TARGET" > "$OUTDIR/wrk_c${C}.txt" 2>&1 || true
  d1=$(read_drops)
  echo "conns=$C drops_delta=$(( d1 - d0 ))" >> "$OUTDIR/drops.txt"
  cat "$OUTDIR/wrk_c${C}.txt" | grep -E "Requests/sec|Latency|50%|75%|90%|99%" || true
done

echo "== done → $OUTDIR (next: python3 parse_wrk.py results_off results_on) =="

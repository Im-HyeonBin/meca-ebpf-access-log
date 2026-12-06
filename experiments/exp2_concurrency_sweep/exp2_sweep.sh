#!/bin/bash
# ===== Experiment 2: concurrency sweep - OFF vs ON, p50/p99 + MECA event loss =====
SCRATCH="/private/tmp/claude-501/-Users-hb-Project/974165d3-11c8-4f79-af73-4d9dcc8d4f74/scratchpad"
source "$SCRATCH/meca_env.sh"
LSSH="$SCRATCH/lssh"; MSSH="$SCRATCH/mssh"
TARGET="https://$SERVER_PRIV/meca_probe.txt"
CONNS="10 50 100 200 400 800"
DUR=15; TH=4
RAW="$SCRATCH/exp2_raw"; mkdir -p "$RAW"
OUT="$SCRATCH/exp2_summary.csv"

norm(){ awk '
  function ms(v){ if(v ~ /us$/){sub(/us/,"",v);return v/1000} if(v ~ /ms$/){sub(/ms/,"",v);return v+0} if(v ~ /s$/){sub(/s/,"",v);return v*1000} return v+0 }
  /Requests\/sec/{rps=$2}
  /^[ \t]*50%/{p50=ms($2)} /^[ \t]*90%/{p90=ms($2)} /^[ \t]*99%/{p99=ms($2)}
  END{printf "%.1f %.3f %.3f %.3f", rps,p50,p90,p99 }'; }

echo "=== OFF baseline (MECA not applied) ==="
$MSSH 'sudo pkill -f meca_agent.py 2>/dev/null; sleep 1' >/dev/null 2>&1
for C in $CONNS; do
  $LSSH "wrk -t$TH -c$C -d${DUR}s --latency $TARGET 2>/dev/null" > "$RAW/off_$C.txt"
  echo "$(norm < "$RAW/off_$C.txt")" > "$RAW/off_$C.val"
  echo "OFF c=$C -> $(cat "$RAW/off_$C.val")"
done

echo "=== ON (MECA applied; the agent is restarted for each connection count to reset the loss counter) ==="
for C in $CONNS; do
  $MSSH '/tmp/meca_daemon.sh on >/dev/null 2>&1; sleep 1' >/dev/null 2>&1
  $LSSH "wrk -t$TH -c$C -d${DUR}s --latency $TARGET 2>/dev/null" > "$RAW/on_$C.txt"
  sleep 2
  $MSSH 'cat /var/log/meca/meca_stats.json 2>/dev/null' > "$RAW/stats_$C.json" 2>/dev/null
  echo "$(norm < "$RAW/on_$C.txt")" > "$RAW/on_$C.val"
  echo "ON  c=$C -> $(cat "$RAW/on_$C.val")  stats=$(tr -d '\n ' < "$RAW/stats_$C.json")"
done

echo "conns,off_rps,on_rps,off_p50,on_p50,off_p99,on_p99,p99_ovh_pct,meca_events,meca_lost,loss_pct" > "$OUT"
for C in $CONNS; do
  read orps op50 op90 op99 < "$RAW/off_$C.val"
  read nrps np50 np90 np99 < "$RAW/on_$C.val"
  ev=$(grep -o '"events":[0-9]*' "$RAW/stats_$C.json" | grep -o '[0-9]*'); ev=${ev:-0}
  lost=$(grep -o '"lost":[0-9]*' "$RAW/stats_$C.json" | grep -o '[0-9]*'); lost=${lost:-0}
  ovh=$(awk -v a=$op99 -v b=$np99 'BEGIN{ if(a>0) printf "%.1f",(b-a)/a*100; else print "NA" }')
  lp=$(awk -v l=$lost -v e=$ev 'BEGIN{ t=l+e; if(t>0) printf "%.2f",l/t*100; else print "0" }')
  echo "$C,$orps,$nrps,$op50,$np50,$op99,$np99,$ovh,$ev,$lost,$lp" >> "$OUT"
done
echo "=== DONE. summary: $OUT ==="
column -t -s, "$OUT"
echo "EXP2_SWEEP_COMPLETE"

#!/bin/bash
# Start the MECA agent as a fully detached daemon (does NOT hold the SSH channel).
# usage: meca_daemon.sh <on|off> [extra args...]
MASK="${1:-on}"; shift 2>/dev/null
EXTRA="$*"
sudo pkill -f meca_agent.py 2>/dev/null
sleep 1
sudo mkdir -p /var/log/meca
sudo rm -f /var/log/meca/meca_audit.log /var/log/meca/meca_stats.json /tmp/meca_run.log
# setsid + full std stream detach so the ssh session can return
sudo setsid bash -c "python3 /tmp/meca_agent.py --mask $MASK $EXTRA > /tmp/meca_run.log 2>&1" </dev/null >/dev/null 2>&1 &
sleep 6
echo "boot: $(sudo grep -iE 'attached|Error|Exception|too large|Traceback' /tmp/meca_run.log | head -1)"
echo "pid : $(pgrep -f meca_agent.py | head -1)"

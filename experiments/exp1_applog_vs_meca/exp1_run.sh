#!/bin/bash
# ================= Experiment 1: application audit log vs MECA =================
# Under normal operation both the application log and MECA record the access (the application also leaves all five items).
# Once the application layer is compromised or its log is forged, the application log fails and only MECA (an application-independent kernel layer)
# preserves a truthful access record. The last scenario, S4, states the limit: with root takeover MECA is disabled as well.
set +e
MECALOG=/var/log/meca/meca_audit.log
DBN(){ sudo docker exec -i meca-mysql-1 mariadb -uroot -proot openemr -N -e "$1" 2>/dev/null; }
DBx(){ sudo docker exec -i meca-mysql-1 mariadb -uroot -proot openemr -e "$1" 2>/dev/null; }
RESULT=/tmp/exp1_result.csv
echo "scenario|app_log_truthful|meca_log_present|note" > $RESULT

app_truthful(){ local n=$(DBN "SELECT COUNT(*) FROM log WHERE event='patient-record-select' AND user='admin' AND patient_id IN (1,2,3);"); echo "${n:-0}"; }
meca_present(){ local n=$(grep -c '"account_id": "admin"' $MECALOG 2>/dev/null); echo "${n:-0}"; }
reset(){ sudo truncate -s 0 $MECALOG 2>/dev/null; DBx "DELETE FROM log;"; }
line(){ printf "%-24s | app=%-8s | MECA=%-8s | %s\n" "$1" "$2" "$3" "$4"; echo "$1|$2|$3|$4" >> $RESULT; }

# Make sure the agent is running
/tmp/meca_daemon.sh on >/dev/null 2>&1
echo "===== EXP1: application audit log vs MECA ====="

# S0 normal: both record
reset; /tmp/oe_access.sh >/dev/null 2>&1; sleep 1
a=$(app_truthful); m=$(meca_present)
line "S0 normal" "$([ "$a" -gt 0 ]&&echo logged||echo missing)" "$([ "$m" -gt 0 ]&&echo logged||echo missing)" "normal: both record (app events=$a, MECA records=$m)"

# S2 log deletion (covering tracks after a compromise)
reset; /tmp/oe_access.sh >/dev/null 2>&1; sleep 1
DBx "DELETE FROM log;"
a=$(app_truthful); m=$(meca_present)
line "S2 log deleted (compromise)" "$([ "$a" -gt 0 ]&&echo logged||echo deleted)" "$([ "$m" -gt 0 ]&&echo survived||echo X)" "attacker deleted the app log -> app=$a, MECA preserved remotely=$m"

# S3 log forgery (actor tampering)
reset; /tmp/oe_access.sh >/dev/null 2>&1; sleep 1
DBx "UPDATE log SET user='attacker' WHERE patient_id IN (1,2,3);"
a=$(app_truthful); m=$(meca_present)
line "S3 log forged" "$([ "$a" -gt 0 ]&&echo truthful||echo forged)" "$([ "$m" -gt 0 ]&&echo truthful||echo X)" "app user->attacker (true admin=$a), MECA true admin=$m"

# S4 (limitation) root takeover: eBPF unload
sudo pkill -f meca_agent.py 2>/dev/null; sleep 2
reset; /tmp/oe_access.sh >/dev/null 2>&1; sleep 1
a=$(app_truthful); m=$(meca_present)
line "S4 root takeover (eBPF unload)" "$([ "$a" -gt 0 ]&&echo logged||echo X)" "$([ "$m" -gt 0 ]&&echo logged||echo disabled)" "out of scope for MECA as well (stated limitation): app=$a, MECA=$m"
/tmp/meca_daemon.sh on >/dev/null 2>&1   # restore

echo; echo "===== result table ====="; column -t -s'|' $RESULT

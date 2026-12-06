#!/bin/bash
# Authenticated OpenEMR session -> access patients (drives both OpenEMR audit log and MECA capture).
BASE="https://127.0.0.1"; J=${1:-/tmp/oe_jar}; rm -f $J
curl -sk -c $J "$BASE/interface/login/login.php?site=default" >/dev/null
curl -sk -b $J -c $J "$BASE/interface/main/main_screen.php?auth=login&site=default" \
  --data-urlencode authProvider=Default --data-urlencode authUser=admin \
  --data-urlencode clearPass=pass123 --data-urlencode languageChoice=1 \
  --data-urlencode login_form=1 --data-urlencode new_login_session_management=1 -o /dev/null
for PID in 1 2 3; do
  curl -sk -b $J "$BASE/interface/patient_file/summary/demographics.php?pid=$PID" \
    -o /tmp/demo_$PID.html -w "  demo pid=$PID http=%{http_code} bytes=%{size_download}\n"
done

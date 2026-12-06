#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Experiment 1 helper: compare the application log and the MECA log for the presence of the five
ISMS-P 2.9.4 access-record fields.
Usage:
  python3 compare_logs.py --applog app_S1.json --meca meca_S1.json --scenario S1
Input (JSON example, one record per scenario):
  { "account_id":"dr_kim", "access_time":"2026-07-10T09:00:00Z",
    "src_ip":"10.0.2.15", "data_subject":"patient_10023", "action":"view_encounter" }
  -> A missing value, empty string or tamper marker (null) is counted as 'missing'.
Output: a console table plus cumulative compare_result.csv (run once per scenario)
"""
import argparse, json, os, csv, sys

FIELDS = [("account_id","Account ID"),("access_time","Access time"),
          ("src_ip","Source"),("data_subject","Data subject"),("action","Action")]

def load(path):
    if not path or not os.path.exists(path): return {}
    try: return json.load(open(path,encoding="utf-8"))
    except Exception: return {}

def score(rec):
    got=[]
    for k,label in FIELDS:
        v=rec.get(k)
        ok = v is not None and str(v).strip()!="" and str(v).strip().lower()!="null"
        got.append((label, ok))
    return got

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--applog"); ap.add_argument("--meca"); ap.add_argument("--scenario",required=True)
    a=ap.parse_args()
    app=score(load(a.applog)); meca=score(load(a.meca))
    app_n=sum(1 for _,ok in app if ok); meca_n=sum(1 for _,ok in meca if ok)

    print(f"\n[{a.scenario}]  app log {app_n}/5   MECA {meca_n}/5")
    print(f"{'field':<14}{'app log':>9}{'MECA':>8}")
    for (label,aok),(_,mok) in zip(app,meca):
        print(f"{label:<14}{'O' if aok else 'X':>9}{'O' if mok else 'X':>8}")

    newfile=not os.path.exists("compare_result.csv")
    with open("compare_result.csv","a",newline="",encoding="utf-8-sig") as f:
        w=csv.writer(f)
        if newfile: w.writerow(["scenario","source"]+[label for _,label in FIELDS]+["total"])
        w.writerow([a.scenario,"app log"]+["O" if ok else "X" for _,ok in app]+[f"{app_n}/5"])
        w.writerow([a.scenario,"MECA"]+["O" if ok else "X" for _,ok in meca]+[f"{meca_n}/5"])
    print("[saved] compare_result.csv (append)")

if __name__=="__main__":
    main()

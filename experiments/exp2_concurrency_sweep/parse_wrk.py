#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wrk sweep result parser -> CSV for tables and plots
Usage: python3 parse_wrk.py results_off results_on
Output: sweep_summary.csv  (conns, mode, rps, p50, p90, p99, drops)
      plus overhead (%): (on_p99 - off_p99)/off_p99
"""
import re, sys, os, csv, glob

def parse_lat(token):
    # '1.23ms' / '250.00us' / '1.05s' → ms
    m=re.match(r"([\d.]+)(us|ms|s)", token)
    if not m: return None
    v=float(m.group(1)); u=m.group(2)
    return v/1000 if u=="us" else (v*1000 if u=="s" else v)

def parse_file(path):
    txt=open(path,encoding="utf-8",errors="ignore").read()
    out={}
    m=re.search(r"Requests/sec:\s*([\d.]+)",txt);  out["rps"]=float(m.group(1)) if m else None
    for pct in ["50%","90%","99%"]:
        m=re.search(rf"{pct}\s+([\d.]+\w+)",txt)
        out[pct]=parse_lat(m.group(1)) if m else None
    return out

def drops_map(d):
    dd={}
    p=os.path.join(d,"drops.txt")
    if os.path.exists(p):
        for line in open(p):
            m=re.search(r"conns=(\d+)\s+drops_delta=(-?\d+)",line)
            if m: dd[int(m.group(1))]=int(m.group(2))
    return dd

def collect(d):
    rows={}
    for f in glob.glob(os.path.join(d,"wrk_c*.txt")):
        c=int(re.search(r"wrk_c(\d+)",f).group(1))
        rows[c]=parse_file(f)
    return rows, drops_map(d)

def main():
    if len(sys.argv)<3:
        print("usage: python3 parse_wrk.py results_off results_on"); sys.exit(1)
    off,offd=collect(sys.argv[1]); on,ond=collect(sys.argv[2])
    conns=sorted(set(off)|set(on))
    with open("sweep_summary.csv","w",newline="",encoding="utf-8-sig") as fh:
        w=csv.writer(fh)
        w.writerow(["conns","off_rps","on_rps","off_p50","on_p50","off_p99","on_p99",
                    "p99_overhead_pct","on_drops(event_loss)"])
        print(f"{'conns':>6}{'off_p99':>10}{'on_p99':>10}{'p99_ovh%':>10}{'drops':>8}")
        for c in conns:
            o=off.get(c,{}); n=on.get(c,{})
            op99=o.get('99%'); np99=n.get('99%')
            ovh=((np99-op99)/op99*100) if (op99 and np99) else None
            w.writerow([c,o.get('rps'),n.get('rps'),o.get('50%'),n.get('50%'),
                        op99,np99, f"{ovh:.1f}" if ovh is not None else "",
                        ond.get(c,"")])
            print(f"{c:>6}{(op99 or 0):>10.2f}{(np99 or 0):>10.2f}"
                  f"{(ovh if ovh is not None else 0):>10.1f}{ond.get(c,0):>8}")
    print("\n[saved] sweep_summary.csv")
    print("What to look at: how the p99 overhead changes as connections increase, and the")
    print("            connection count at which drops first exceed 0 (the loss-free upper bound).")

if __name__=="__main__":
    main()

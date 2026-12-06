#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Experiment 3: adversarial masking evaluation
------------------------------------------------------------
Purpose: zero false positives / false negatives measured on synthetic data written in the same
         format as the regexes is a circular check. This script re-measures precision, recall, F1
         and the confusion matrix on an adversarial corpus that includes format variants, chunk-boundary
         splits and negative cases.

Output: (1) the real miss rate of the paper's regexes (narrow)  (2) the gain from the improved regexes (hardened)
        The 'zero misses' claim holds only for canonical formats inside the collection buffer.
Usage:  python3 masking_eval.py   (no external libraries needed)

The corpus deliberately keeps Korean-language test inputs: resident registration numbers and
Korean phone numbers appear inside Korean sentences in real traffic.
"""
import re, unicodedata, csv, sys

# -- Masking regexes described in the paper (three canonical patterns) --───────────────────────
NARROW = {
    "RRN":      re.compile(r"\d{6}-[1-4]\d{6}"),        # resident registration number 6-7 (YYMMDD-Gxxxxxx)
    "PHONE":    re.compile(r"010-\d{4}-\d{4}"),          # contact number 010-XXXX-XXXX
    "PASSWORD": re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*\S+"),
}

# -- Improved (hardened) regexes: absorb format variants, separators, country codes and old prefixes --────────
HARDENED = {
    "RRN":      re.compile(r"\d{6}[-\s.]?[1-4]\d{6}"),
    "PHONE":    re.compile(r"(?:\+?82[-\s.]?)?01[016789][-\s.]?\d{3,4}[-\s.]?\d{4}"),
    "PASSWORD": re.compile(r"(?i)(?:password|passwd|pwd|pass|pw)\s*[\"']?\s*[:=]\s*[\"']?\S+"),
}

def normalize_fullwidth(s):
    # Full-width digits/symbols -> half-width (NFKC). Kernel masking matches bytes, so it also misses full-width forms.
    return unicodedata.normalize("NFKC", s)

# -- Labeled adversarial corpus (label=1: contains PII that must be masked) --───
def build_corpus():
    C = []  # (text, kind, label, group)  group: canonical / variant / boundary / negative
    add = lambda *a: C.append(a)

    # 1) canonical (the form verified in the paper): narrow must catch these too
    add("환자 주민등록번호 900101-1234567 확인", "RRN", 1, "canonical")
    add("연락처 010-1234-5678 로 통보", "PHONE", 1, "canonical")
    add('{"password": "S3cr3t!"}'.replace('"password": ', "password="), "PASSWORD", 1, "canonical")

    # 2) format variants: common in real traffic but missed by narrow
    add("주민번호 900101-1234567 없이 9001011234567 로 전송", "RRN", 1, "variant")     # no hyphen
    add("주민 900101 1234567 (공백 구분)", "RRN", 1, "variant")                        # space separated
    add("주민 900101.1234567 (점 구분)", "RRN", 1, "variant")                          # dot separated
    add("구번호 011-234-5678 사용자", "PHONE", 1, "variant")                           # old mobile prefix 011
    add("국제표기 +82-10-1234-5678", "PHONE", 1, "variant")                            # country code
    add("하이픈없음 01012345678", "PHONE", 1, "variant")                               # no hyphen
    add("점표기 010.1234.5678", "PHONE", 1, "variant")                                 # dot separated
    add("전각 ０１０－１２３４－５６７８ 표기", "PHONE", 1, "variant")                    # full-width (limit of byte matching)
    add('pw = "letmein123"', "PASSWORD", 1, "variant")                                 # abbreviated key 'pw'
    add("PASSWORD : hunter2", "PASSWORD", 1, "variant")                                # upper case plus space
    add('{"pass":"qwerty"}', "PASSWORD", 1, "variant")                                 # JSON quotes

    # 3) boundary splits: a record cut at the 16 KB collection-buffer boundary
    #    The first digits land in one chunk and the rest in the next, so single-chunk matching fails (miss)
    add("...버퍼끝 900101-", "RRN", 1, "boundary")     # chunk A (trailing digits cut off)
    add("1234567 다음버퍼시작...", "RRN", 1, "boundary") # chunk B (leading digits missing)

    # 4) negatives: masking these is a false positive (FP); used to measure precision
    add("주문번호 123456-7890123 (PII 아님)", "NONE", 0, "negative")                    # looks like an RRN, but the gender digit is not 1-4, so this is a real false-positive trigger
    add("전화 요금 010원 청구, 계좌 1234-5678", "NONE", 0, "negative")
    add("password 정책을 강화하세요", "NONE", 0, "negative")                            # keyword only, no value (a sentence)
    add("버전 900101-1000000 빌드넘버", "NONE", 0, "negative")                          # digit string but not PII
    return C

def masked(patterns, text):
    """Count the text as masked if any pattern matches"""
    for rgx in patterns.values():
        if rgx.search(text):
            return True
    return False

def evaluate(name, patterns, corpus, nfkc=False):
    TP=FP=FN=TN=0
    misses=[]
    for text, kind, label, group in corpus:
        t = normalize_fullwidth(text) if nfkc else text
        pred = masked(patterns, t)
        if label==1 and pred: TP+=1
        elif label==1 and not pred: FN+=1; misses.append((group,kind,text))
        elif label==0 and pred: FP+=1; misses.append(("FP",kind,text))
        else: TN+=1
    prec = TP/(TP+FP) if TP+FP else 0.0
    rec  = TP/(TP+FN) if TP+FN else 0.0
    f1   = 2*prec*rec/(prec+rec) if prec+rec else 0.0
    return dict(name=name,TP=TP,FP=FP,FN=FN,TN=TN,prec=prec,rec=rec,f1=f1,misses=misses)

def main():
    C = build_corpus()
    pos = sum(1 for *_,l,_ in [(x[0],x[1],x[2],x[3]) for x in C] if l==1)
    print(f"Corpus: {len(C)} items ({sum(1 for x in C if x[2]==1)} with PII / {sum(1 for x in C if x[2]==0)} negatives)\n")
    rows=[]
    rows.append(evaluate("paper regex (narrow, byte)", NARROW, C, nfkc=False))
    rows.append(evaluate("paper regex + NFKC normalization", NARROW, C, nfkc=True))
    rows.append(evaluate("improved regex (hardened) + NFKC", HARDENED, C, nfkc=True))

    hdr=f"{'config':<34}{'TP':>4}{'FP':>4}{'FN':>4}{'TN':>4}{'  precision':>12}{'  recall':>9}{'  F1':>8}"
    print(hdr); print("-"*len(hdr))
    for r in rows:
        print(f"{r['name']:<34}{r['TP']:>4}{r['FP']:>4}{r['FN']:>4}{r['TN']:>4}"
              f"{r['prec']*100:>8.1f}%{r['rec']*100:>8.1f}%{r['f1']*100:>7.1f}%")
    print()
    print("-- Cases missed by the paper regex (narrow): false negatives --")
    for g,k,txt in rows[0]['misses']:
        if g!="FP": print(f"  [{g:<9}/{k:<8}] {txt}")
    print("\nReading: narrow is perfect on canonical formats, but its recall drops sharply once format variants and boundary splits are added.")
    print("      Zero misses therefore holds only for canonical formats inside the collection buffer.")

    # Save CSV
    with open("masking_result.csv","w",newline="",encoding="utf-8-sig") as f:
        w=csv.writer(f); w.writerow(["config","TP","FP","FN","TN","precision","recall","F1"])
        for r in rows: w.writerow([r['name'],r['TP'],r['FP'],r['FN'],r['TN'],
                                   f"{r['prec']:.3f}",f"{r['rec']:.3f}",f"{r['f1']:.3f}"])
    print("\n[saved] masking_result.csv")

if __name__=="__main__":
    main()

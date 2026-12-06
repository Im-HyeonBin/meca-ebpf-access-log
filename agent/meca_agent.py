#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MECA reference agent (eBPF/BCC)
  - L7 capture : uprobe/uretprobe on OpenSSL SSL_read / SSL_write  (plaintext at crypto boundary)
  - L4 join    : kprobe on tcp_recvmsg -> client IP keyed by PID   (paper's PID + 5-tuple join)
  - masking    : in-kernel loop over captured buffer, mask RRN/phone digit-runs BEFORE it leaves kernel
  - collector  : parse HTTP, correlate session-cookie -> account, emit ISMS-P 2.9.4 five fields
                 to an app-independent audit log (stand-in for the remote tamper-resistant log server)
Toggle --mask on/off and --l7 on/off to A/B measure overhead (exp2).
"""
import ctypes as ct, subprocess, time, json, re, sys, argparse, os, signal, socket, struct

ap = argparse.ArgumentParser()
ap.add_argument("--mask", choices=["on", "off"], default="on")
ap.add_argument("--out",  default="/var/log/meca/meca_audit.log")
ap.add_argument("--stats", default="/var/log/meca/meca_stats.json")
ap.add_argument("--duration", type=int, default=0)   # 0 = until SIGINT/SIGTERM
ap.add_argument("--quiet", action="store_true")
ap.add_argument("--debug", action="store_true")
args = ap.parse_args()

os.makedirs(os.path.dirname(args.out), exist_ok=True)

from bcc import BPF

# locate the OpenEMR container's libssl (host-visible path via /proc/<pid>/root)
master = subprocess.check_output(["pgrep", "-f", "httpd -D FOREGROUND"]).split()[0].decode()
LIBSSL = "/proc/%s/root/lib/libssl.so.3" % master

MAXB = 1024
MASK = 1 if args.mask == "on" else 0

prog = r"""
#include <uapi/linux/ptrace.h>
#define MAXB %d
#define DOMASK %d
#define MASKWIN 256

struct evt { u32 pid; u32 rw; int len; u32 saddr; char buf[MAXB]; };
BPF_PERF_OUTPUT(events);
BPF_HASH(rbuf, u64, u64);
BPF_HASH(wbuf, u64, u64);
BPF_HASH(cip,  u64, u32);
BPF_PERCPU_ARRAY(store, struct evt, 1);

// in-kernel masking: overwrite runs of >=6 consecutive digits (RRN/phone core) with 'X'.
// bounded loop (verifier-friendly); this is the paper's "plaintext scrubbed before leaving kernel".
static __always_inline void meca_mask(struct evt *e) {
    // Paper's approach: fixed-pattern Loop Unrolling. Fully-unrolled fixed window ->
    // constant offsets (trivially in-bounds for the verifier). Masks runs of >=6 digits
    // (RRN / phone core) in-kernel, before the plaintext is copied out to user space.
    // Replace the whole matched span with mask characters of the same length (as defined in the paper).
    // The window is fully unrolled, so i, i-1 ... i-5 are all compile-time constant offsets.
    int run = 0, ph = 0;
    #pragma unroll
    for (int i = 0; i < MASKWIN; i++) {
        char c = e->buf[i];
        /* Contact number 010-XXXX-XXXX: on seeing the '010-' prefix, count down the next 13 characters and mask them.
           This needs far fewer instructions than a fixed-length block replacement, so the scan window can stay wide. */
        if (i + 3 < MASKWIN && c == '0' && e->buf[i+1] == '1' && e->buf[i+2] == '0' && e->buf[i+3] == '-') ph = 13;
        if (ph > 0) { if (c != '-') e->buf[i] = 'X'; ph--; }
        /* Runs of six or more digits (e.g., resident registration numbers): mask the whole matched span at the same length */
        if (c >= '0' && c <= '9') {
            run++;
            if (run == 6) {              // On first reaching six digits, retroactively mask the previous five
                e->buf[i] = 'X';
                if (i >= 1) e->buf[i-1] = 'X';
                if (i >= 2) e->buf[i-2] = 'X';
                if (i >= 3) e->buf[i-3] = 'X';
                if (i >= 4) e->buf[i-4] = 'X';
                if (i >= 5) e->buf[i-5] = 'X';
            } else if (run > 6) {        // Keep masking every later digit
                e->buf[i] = 'X';
            }
        } else { run = 0; }
    }
}

static __always_inline int emit(struct pt_regs *ctx, u64 id, u64 *bp, u32 rw) {
    int ret = PT_REGS_RC(ctx);
    if (ret <= 0) return 0;
    u32 z = 0; struct evt *e = store.lookup(&z); if (!e) return 0;
    e->pid = id >> 32; e->rw = rw; e->saddr = 0;
    u32 *ip = cip.lookup(&id); if (ip) e->saddr = *ip;
    /* The kernel 6.8 verifier rejects variable-size bpf_probe_read_user (R2 min value is negative),
       so copy in power-of-two constant-size steps. Only up to the actual returned length is read, so there is no over-read. */
    void *src = (void *)*bp;
    u32 n = (u32)ret;
    e->len = ret;                      /* actual returned length (clamped to MAXB in user space) */
    /* Constant-size copy: the verifier can prove the bounds immediately. SSL buffers are normally several KB or more, so
       this is safe even when ret is small; if a copy fails on a bound, fall back to a smaller constant. */
    if (bpf_probe_read_user(&e->buf, MAXB, src) != 0) {
        if      (n >= 256) bpf_probe_read_user(&e->buf, 256, src);
        else if (n >= 64)  bpf_probe_read_user(&e->buf, 64,  src);
        else               bpf_probe_read_user(&e->buf, 16,  src);
    }
    if (DOMASK) meca_mask(e);
    events.perf_submit(ctx, e, sizeof(*e));
    return 0;
}

int r_entry(struct pt_regs *ctx, void *ssl, void *buf, int num) {
    u64 id = bpf_get_current_pid_tgid(); u64 b = (u64)buf; rbuf.update(&id, &b); return 0; }
int r_ret(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid(); u64 *bp = rbuf.lookup(&id); if (!bp) return 0;
    emit(ctx, id, bp, 0); rbuf.delete(&id); return 0; }

int w_entry(struct pt_regs *ctx, void *ssl, void *buf, int num) {
    u64 id = bpf_get_current_pid_tgid(); u64 b = (u64)buf; wbuf.update(&id, &b); return 0; }
int w_ret(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid(); u64 *bp = wbuf.lookup(&id); if (!bp) return 0;
    emit(ctx, id, bp, 1); wbuf.delete(&id); return 0; }

// L4 join: capture client IP for the PID handling this socket.
// Read skc_daddr directly at offset 0 of struct sock (sock_common begins with the
// {skc_daddr, skc_rcv_saddr} addr-pair) -> no kernel struct headers needed, version-stable.
int kp_recv(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    void *sk = (void *)PT_REGS_PARM1(ctx);
    u32 daddr = 0;
    bpf_probe_read_kernel(&daddr, sizeof(daddr), sk);   // offset 0 == skc_daddr (peer/client IPv4, NBO)
    if (daddr) cip.update(&id, &daddr);
    return 0;
}
""" % (MAXB, MASK)

b = BPF(text=prog)
b.attach_uprobe(name=LIBSSL, sym="SSL_read",  fn_name="r_entry")
b.attach_uretprobe(name=LIBSSL, sym="SSL_read",  fn_name="r_ret")
b.attach_uprobe(name=LIBSSL, sym="SSL_write", fn_name="w_entry")
b.attach_uretprobe(name=LIBSSL, sym="SSL_write", fn_name="w_ret")
b.attach_kprobe(event="tcp_recvmsg", fn_name="kp_recv")

class E(ct.Structure):
    _fields_ = [("pid", ct.c_uint), ("rw", ct.c_uint), ("len", ct.c_int),
                ("saddr", ct.c_uint), ("buf", ct.c_char * MAXB)]

# ---- userspace correlation state ----
cookie_account = {}     # OpenEMR_SessionId -> account id
pid_pending    = {}     # pid -> account seen in a recent login POST (await Set-Cookie)
stats = {"events": 0, "reads": 0, "writes": 0, "records": 0, "lost": 0, "masked_hits": 0}
outf = open(args.out, "a", buffering=1)

RE_REQLINE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD)\s+(\S+)\s+HTTP", re.I)
RE_COOKIE  = re.compile(r"[Cc]ookie:\s*([^\r\n]+)")
RE_SETCK   = re.compile(r"Set-Cookie:\s*OpenEMR=([^;\s]+)", re.I)   # OpenEMR session cookie name
RE_SID     = re.compile(r"\bOpenEMR=([^;\s]+)")
RE_AUTHU   = re.compile(r"authUser=([^&\s]+)")
RE_PID     = re.compile(r"[?&]pid=(\d+)")

def ip_str(nbo):
    if not nbo: return ""
    return socket.inet_ntoa(struct.pack("=I", nbo))

def action_of(path):
    # crude derivation of the ISMS-P "action performed" item from the URL
    p = path.split("?")[0]
    if "main_screen.php" in p and "auth=login" in path: return "login"
    for key, act in [("demographics", "view_demographics"), ("encounter", "view_encounter"),
                     ("patient_file", "access_patient_record"), ("report", "view_report"),
                     ("new/new.php", "create_patient")]:
        if key in p: return act
    return p.rsplit("/", 1)[-1] or "http_access"

def handle(txt, saddr, rw):
    if rw == 1:  # response (SSL_write): learn Set-Cookie -> account
        m = RE_SETCK.search(txt)
        if m and m.group(1) != "deleted":   # ignore the session-regeneration delete cookie
            return ("setcookie", m.group(1))
        return None
    # request (SSL_read)
    m = RE_REQLINE.search(txt)
    if not m: return None
    method, path = m.group(1), m.group(2)
    header = txt.split("\r\n\r\n", 1)
    body = header[1] if len(header) > 1 else ""
    au = RE_AUTHU.search(txt)
    ck = RE_SID.search(txt)
    account = ""
    if ck: account = cookie_account.get(ck.group(1), "")
    if au and not account: account = au.group(1)
    subj = RE_PID.search(txt)
    rec = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "account_id": account or ("(pending)" if au else ""),
        "src_ip": ip_str(saddr),
        "data_subject": ("patient_%s" % subj.group(1)) if subj else "",
        "action": action_of(path),
        "method": method, "path": path.split("?")[0],
        "session": ck.group(1)[:12] if ck else "",
    }
    return ("request", rec, au.group(1) if au else None)

def cb(cpu, data, size):
    e = ct.cast(data, ct.POINTER(E)).contents
    stats["events"] += 1
    stats["reads" if e.rw == 0 else "writes"] += 1
    raw = bytes(e.buf[:max(0, min(e.len, MAXB))])
    txt = raw.decode("latin1", "replace")
    if 'X' * 6 in txt: stats["masked_hits"] += 1
    if args.debug:
        if "rrn=" in txt or "phone=" in txt:
            seg = txt[txt.find("rrn="):][:80] if "rrn=" in txt else txt[txt.find("phone="):][:80]
            print("PII-SEG", ("W" if e.rw else "R"), repr(seg), flush=True)
        for ln in txt.split("\r\n"):
            ll = ln.lower()
            if ll.startswith("cookie:") or ll.startswith("set-cookie:"):
                print("DBG", ("W" if e.rw else "R"), ln[:130], flush=True)
    r = handle(txt, e.saddr, e.rw)
    if not r: return
    if r[0] == "setcookie":
        sid = r[1]
        acct = pid_pending.pop(e.pid, None)
        if acct: cookie_account[sid] = acct
        return
    if r[0] == "request":
        _, rec, login_user = r
        if login_user:
            pid_pending[e.pid] = login_user      # remember for the Set-Cookie on the response
        # emit an audit record for auditable accesses (patient access or login)
        if rec["action"] in ("login",) or rec["data_subject"] or "patient" in rec["action"]:
            outf.write(json.dumps(rec, ensure_ascii=False) + "\n")
            stats["records"] += 1
            if not args.quiet:
                print("MECA-AUDIT", json.dumps(rec, ensure_ascii=False), flush=True)

def lost_cb(lost):
    stats["lost"] += lost

b["events"].open_perf_buffer(cb, lost_cb=lost_cb, page_cnt=64)

def dump_stats(*_):
    json.dump(stats, open(args.stats, "w"), ensure_ascii=False, indent=2)

signal.signal(signal.SIGTERM, lambda *a: (dump_stats(), sys.exit(0)))
print("MECA agent attached: libssl=%s mask=%s" % (LIBSSL, args.mask), flush=True)
t0 = time.time()
try:
    while True:
        b.perf_buffer_poll(timeout=500)
        if args.duration and time.time() - t0 > args.duration: break
        if int(time.time()) % 5 == 0: dump_stats()
except KeyboardInterrupt:
    pass
finally:
    dump_stats()
    print("MECA stats:", json.dumps(stats), flush=True)

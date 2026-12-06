# MECA: eBPF access-log visibility for cloud EMR

Reference implementation and reproduction experiments for MECA (Medical eBPF Compliance Architecture).
MECA observes TLS plaintext access events of an EMR application from the kernel and masks personal
information in the kernel before the events reach an independent collector.

Paper: *MECA: A Medical eBPF Compliance Architecture for Access-Log Visibility in Cloud-Based EMR
Systems*, Convergence Security Journal (KCI) 26(4), 2026.
[DOI: 10.33778/kcsa.2026.26.4.277](https://doi.org/10.33778/kcsa.2026.26.4.277)

> The agent in this repository is a reference implementation rewritten from the techniques described
> in the paper. The original test bed was deleted after the experiments, so absolute numbers can differ
> from the original implementation; the experiments are meant to reproduce trends.

## What the experiments examine

In the cloud shared-responsibility model, access auditing for an EMR often depends on application-layer
logs. Such logs can be deleted or forged after a compromise, and nothing is recorded when logging is
switched off. MECA records access from the kernel, outside the application, as a separate path.

| Experiment | What it measures | Observation |
|---|---|---|
| exp1 | Application log vs MECA | When the application log is disabled, deleted or forged, only MECA keeps a truthful access record. Root takeover (unloading the eBPF program) defeats both. |
| exp2 | Throughput and event loss under a connection sweep | With the reference agent attached, throughput was 35.8-44.8% lower than without it across 10-800 connections. Event loss ranged from 0.65% to 11.31% and did not grow monotonically with load. |
| exp3 | Masking coverage on an adversarial corpus | Compares the paper's regexes, the same regexes with NFKC normalization, and an improved regex set on format variants, chunk-boundary splits and negatives. |

Results are in `results/`. The exp2 figures are for this reference agent under saturating load; the
low-load overhead is discussed in the paper.

## Layout

```
agent/
  meca_agent.py           eBPF/BCC agent: SSL_read/SSL_write uprobes, tcp_recvmsg kprobe joined by PID,
                          in-kernel masking, and an independent collector
  meca_agent_paperenv.py  variant used to reproduce the paper environment (simple masking: every digit
                          from the sixth in a run is replaced)
  meca_daemon.sh          starts the agent fully detached from the SSH session
testbed/
  docker-compose.yml      local OpenEMR 7.0.3 + MariaDB test bed
  oe_seed.sh              seeds synthetic patients (fake RRN-format numbers and phones) for the masking demo
  oe_access.sh            opens an authenticated session and views patients (drives both logs)
experiments/
  exp1_applog_vs_meca/    log deletion, forgery and disabling scenarios
  exp2_concurrency_sweep/ wrk connection sweep and aggregation
  exp3_adversarial_masking/ masking evaluation on format variants and boundary splits
results/                  summary CSVs
```

## Requirements

| Item | Value |
|---|---|
| Kernel | Linux with eBPF, uprobes and kprobes available (tested on 6.8) |
| BCC | `bcc` and its Python bindings |
| Containers | Docker with docker compose |
| Load tool | `wrk` (exp2) |

`MASKWIN` in the agents is the size of the in-kernel masking window. The eBPF verifier limits the number
of instructions, so a window that fits for simple masking logic may be rejected for more elaborate
logic. If the program is rejected as too large, lower `MASKWIN`.

## Reproduce

```bash
# 1) Start the test bed and seed synthetic patients
cd testbed && docker compose up -d && ./oe_seed.sh

# 2) Start the MECA agent with masking on
sudo ./agent/meca_daemon.sh on

# 3) Run the experiments
cd experiments/exp1_applog_vs_meca && sudo ./exp1_run.sh
cd ../exp2_concurrency_sweep && ./sweep.sh && python3 parse_wrk.py results_off results_on
cd ../exp3_adversarial_masking && python3 masking_eval.py
```

The target addresses and database password in `testbed/` are local Docker examples; replace them for
your environment. All seed data is synthetic.

## Limitations

- An attacker with root can unload the eBPF program and bypass MECA. Experiment exp1 (S4) records this boundary.
- Because capture is limited to one SSL call buffer, personal data in the later part of a large response body is outside the collected and masked range.
- The throughput and event-loss figures were observed on a single cloud, a single EMR, a synthetic cohort and the Apache prefork model.

## License

MIT. See [LICENSE](LICENSE).

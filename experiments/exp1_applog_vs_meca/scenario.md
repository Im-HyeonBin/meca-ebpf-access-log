# Experiment 1: application audit log vs MECA

**Question.** OpenEMR's own audit log can also record the five access-record items. What does an
application-independent kernel layer add?

Under normal operation both record all five items (5/5). Once the application layer is compromised
or misconfigured, the application log fails and only MECA keeps a truthful record. The value of MECA
is therefore not the ability to record five items but the integrity of recording them without trusting
or modifying the application.

## Test bed
- OpenEMR (PHP-FPM) on EC2, the MECA agent on the same host kernel, and a client that drives the load and the tampering.
- OpenEMR audit logging enabled: Administration -> Globals -> Logging -> **Audit Logging ON**.

## Scenarios (each runs the same "view one patient" transaction)

| # | Scenario | Application tampering | Application log | MECA |
|---|----------|----------------------|-----------------|------|
| S0 | Normal | none | 5/5 recorded | 5/5 recorded |
| S1 | Audit logging disabled | Audit Logging set to OFF in Globals | **0/5 (missing)** | 5/5 recorded |
| S2 | Log deletion (covering tracks after a compromise) | `DELETE FROM log WHERE ...` (assumes web-shell or DB access) | **deleted** | 5/5 (already shipped to the remote log server) |
| S3 | Log forgery | UPDATE on the log table to alter the account or data subject | **forged (untrustworthy)** | 5/5 (disagreement with the independent record exposes it) |
| S4 | Limitation: kernel root takeover | `bpftool prog detach` unloads the eBPF program | unaffected | **MECA is also 0/5: out of scope** |

S4 is included on purpose. MECA does not claim tamper resistance against a root attacker; the claim is
limited to independence from application-layer compromise.

## Procedure
1. Run the same transaction in each scenario and collect the application log (`log` table or file) and the MECA log.
2. Compare the five ISMS-P 2.9.4 fields (account ID, access time, source, data subject, action) with `compare_logs.py`.
3. Produce the result table (S0-S4 x {application log, MECA} x five fields).

## Relation to the threat model
The scenarios map one-to-one onto the "attacker who controls the application" cases of the threat model.
MECA is a second, application-independent audit tier rather than a replacement for the application log;
S1-S3 are the cases in which only MECA survives.

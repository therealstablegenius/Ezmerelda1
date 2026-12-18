# Hazard Analysis (summary)

| ID | Hazard | Cause | Mitigation (req) | Residual |
|---|---|---|---|---|
| H-01 | Cabin depressurization | Unbounded/repeated vent, stale pressure | REQ-ENV-01, REQ-SENS-01/02, cooldown | Bench only; no hardware |
| H-02 | Hyperoxia fire | Repeated O2 boost, unknown O2 | REQ-ENV-01, REQ-SENS-02, REQ-PHYS-01 | — |
| H-03 | AI actuates without human | Prompt injection, model error, forged frame | REQ-AUTH-01/02/03, REQ-ISO-01, allowlist | Key provisioning is operator duty |
| H-04 | Replay of a valid command | Captured frame, reboot seq reset | REQ-REPLAY-01 | Persisted seq storage integrity |
| H-05 | Acting on false state | Sensor fault/drift/staleness, nominal defaults | REQ-SENS-01/02/03, TMR | Common-mode sensor failure |
| H-06 | False confidence | Hardcoded/self-reported score | REQ-UNC-01 kernel ceiling | Bound, not calibrated probability |
| H-07 | Assumed actuation | Simulator state treated as physical | REQ-PHYS-01 confirmation deadline | Sensor placement/coverage |
| H-08 | Audit tampering / loss | Deletion, reorder, power loss | REQ-AUDIT-01, fsync, linkage+seq | Tail truncation needs external anchor |
| H-09 | Ordnance actuation | Wrong subsystem routing | REQ-ORD-01 no code path | — |
| H-10 | Numerical wrap | Overflow in projection/timestamps | REQ-NUM-01 checked arithmetic | Fuzz coverage ongoing |
| H-11 | Mode confusion | Software clears SafeHold | REQ-MODE-01/02/03 | Human recovery procedure |
| H-12 | Key compromise | Keys in source, world-readable files | REQ-AUTH-01, refused draft keys, 0600/systemd creds | TPM/HSM provisioning not yet done on hardware |

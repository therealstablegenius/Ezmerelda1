# AXIOM0 High-Assurance Safety Kernel V2 — Requirements

Designation: **NASA-inspired engineering architecture**. This document
is part of an assurance case in the spirit of NASA-STD-8739.8B
(assurance throughout the lifecycle, objective evidence, independent
evaluation). It is not a compliance claim.

| ID | Requirement |
|---|---|
| REQ-MODE-01 | The kernel shall boot inhibited (SafeHold) and shall prevent every state-changing actuation command outside Nominal mode. |
| REQ-MODE-02 | Mode transitions by software shall be escalation-only. Recovery to Nominal shall require human authorization and fresh reconciled sensors. EmergencyShutdown shall latch until hardware reset. |
| REQ-MODE-03 | TriggerSafeHold shall be available to any authenticated sender, ungated by confidence, human token, or ARM. |
| REQ-SENS-01 | Sensor channels shall be validated for validity flag, timestamp freshness (≤500 ms), future skew (≤250 ms), TMR disagreement (≤1.5 kPa), and physical bounds (50–120 kPa) on both pressure and O2. |
| REQ-SENS-02 | Missing telemetry shall remain unknown (None) and shall inhibit actuation. No nominal defaults. |
| REQ-SENS-03 | A watchdog gap >500 ms shall escalate to SafeHold; fresh valid sensors plus human recovery shall restore Nominal. |
| REQ-AUTH-01 | No embedded, default, or demonstration keys shall exist in source. Keys shall be provisioned from hardware-protected storage (TPM/HSM/secure element via systemd credentials or 0600 credential files); known-compromised draft keys shall be refused. |
| REQ-AUTH-02 | The kernel shall compute HMAC-SHA256 itself over the canonical frame and compare in constant time. |
| REQ-AUTH-03 | Actuation shall require a non-zero human authorization token and an active physical ARM interlock. |
| REQ-REPLAY-01 | Sequence ids shall be strictly monotonic, persisted across reboot, consumed on any authenticated command, and u64::MAX shall be rejected. TTL ≤5 s; future commands rejected. |
| REQ-AUDIT-01 | Every flight-recorder record shall verify HMAC, prev-hash linkage, and sequence continuity on boot. Middle deletion/reordering shall be detected; a torn final line shall truncate to the last valid record and be reported. |
| REQ-NUM-01 | All kernel arithmetic shall be fixed-point with checked/saturating operations; release builds shall keep overflow checks on. Invalid measurement ranges shall fault, never wrap. |
| REQ-UNC-01 | Confidence shall be an evidence-derived bound (margin, sensor spread, freshness), never a hardcoded score. The kernel shall independently compute a ceiling from its own sensor evidence and reject claims above it. Confidence is necessary, never sufficient. |
| REQ-PHYS-01 | Accepted ≠ actuated. Actuation shall remain pending until sensors observe the expected change before a deadline; unconfirmed actuation shall fault to SafeHold. Simulated state shall never be presented as physical evidence. |
| REQ-ISO-01 | The proposer shall hold no keys; the signer shall sign only human-authorized proposals; proposer and signer shall run as separate OS users under systemd sandboxing (see deploy/). A Python class name is not isolation. |
| REQ-ORD-01 | Ordnance and propulsion shall have no actuation path in code. |
| REQ-ENV-01 | Step ≤2.0 kPa, cooldown 30 s, projected state inside 95 kPa floor / 110 kPa O2 ceiling, validated before commit. |

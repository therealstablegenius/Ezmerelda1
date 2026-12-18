# Assurance Case — AXIOM0 High-Assurance Safety Kernel V2

Designation: **NASA-inspired engineering architecture.** Inspired by
NASA-STD-8739.8B's assurance-through-lifecycle approach: documented
requirements, hazard analysis, traceability, and objective evidence at
each stage, with independent evaluation. No NASA, DO-178C, or IEC 61508
compliance or certification is claimed.

## Evidence held today
- Requirements, hazards, traceability: this directory.
- 21 Rust tests (incl. SHA/HMAC published vectors, cross-language wire
  vector, 10k-frame deterministic fuzz) and 33 Python tests, all passing;
  release profile keeps overflow checks on.
- Two-phase physical verification (signed hardware ack + TMR sensor
  confirmation, both required), dual-key SafeHold recovery, O2 partial-
  pressure semantics, HSM trait/client boundary, OS-isolated proposer
  process, Kani proof harnesses (cfg-gated, not yet run), seccomp profile.
- Fault-injection tests: forged MAC, replay-after-rejection, sensor
  disagreement/staleness/bounds, watchdog gap, unconfirmed actuation,
  audit deletion, torn-tail power loss, credential permission refusal.

## Lifecycle gates before any operational use
1. Independent code review by a non-author; findings tracked to closure.
2. Hardware-in-the-loop bench: real sensors, ARM switch, TPM/HSM key
   provisioning, actuation confirmation with physical measurement.
3. Property-based / coverage-guided fuzzing of frame parser and kernel;
   MC/DC-style branch coverage report for gate logic.
4. Confidence calibration against bench data (the current bound is a
   documented penalty function, not a calibrated probability).
5. External audit anchor (periodic signed checkpoint off-device) to
   detect tail truncation.
6. OS isolation verification on target: systemd units in deploy/,
   separate users, socket boundary between proposer and signer.
7. Formal specification of mode/gate state machine and model checking.

Until those gates close: simulation and bench use only.

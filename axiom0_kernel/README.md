# AXIOM0 High-Assurance Safety Kernel V2 (Rust, no_std)

**NASA-inspired engineering architecture** — assurance case in `../assurance/` (requirements, hazard analysis, traceability, lifecycle gates).

Howard Rice · AXIOM0 → Ollama → Ezmerelda

Ezmerelda proposes. This kernel disposes. The advisory layer holds no
signing keys and cannot mutate state; commands arrive as a canonical
42-byte frame + HMAC-SHA256 tag, and the kernel verifies everything
itself before committing anything.

**Simulation / bench only. Not flight software. No certification is
claimed** — the standards below are design targets that shaped the
code, not compliance findings. Certification (DO-178C, IEC 61508 SIL,
NASA NPR 7150.2 class processes) is an organizational process of
requirements, traceability, independent verification, and audits;
no code snippet confers it, and claiming otherwise would be exactly
the overclaim AXIOM0 exists to prevent.

## Architecture

```
Operator ──► EzmereldaSandbox (Python, no keys, advisory only)
                 │  proposal (allowlisted intent, margin-based confidence)
                 ▼
             MissionBusSigner (bus key from secure storage,
                 │  signs only with human authorization token)
                 │  42-byte frame + HMAC-SHA256
                 ▼
             Axiom0SafetyKernel (Rust, no_std, forbid unsafe)
                 mode → freshness → replay → TTL → confidence →
                 human auth → ARM interlock → step/cooldown → envelope
                 │  commit only after every gate passes
                 ▼
             FlightRecorder (HMAC-signed, hash-linked, fsync)
```

## What the kernel enforces

- Boots into **SafeHold**; actuation requires Nominal mode, fresh
  TMR-reconciled sensors, human authorization, *and* the physical ARM
  interlock. Confidence ≥ 95% is necessary, never sufficient — a
  proposer can always claim confidence.
- **TMR sensor reconciliation**: median select, disagreement / stale /
  invalid / out-of-bounds checks on both channels, watchdog escalation
  with a human-authorized recovery path. EmergencyShutdown latches.
- **Replay defense**: monotonic seq, consumed on any authenticated
  command (a rejected command cannot be replayed into a changed
  state), persisted seq across reboot, bounded TTL, future-command
  rejection.
- **Envelope**: ≤ 2.0 kPa step, 30 s cooldown, projected state must
  stay inside 95 kPa floor / 110 kPa O2 ceiling; state commits only
  after validation, never before.
- **Ordnance / propulsion**: no actuation path exists in the code.
- **SafeHold** is always available to an authenticated sender and is
  never gated by confidence or ARM — the fail-safe direction stays open.
- Self-contained SHA-256/HMAC (FIPS 180-4 / RFC 2104 test vectors),
  fixed-point arithmetic only, zero allocation, overflow checks on in
  release, hash chain over every authenticated command and outcome.

## Fixes over the original draft

| Draft flaw | Fix |
|---|---|
| Mode never enforced — SafeHold still actuated | Mode gate; boots inhibited |
| `transition_mode` let software clear SafeHold | Escalation-only; human + fresh sensors to recover |
| Life-support needed no human auth / ARM | Both required, always |
| Kernel trusted a caller-supplied `expected_mac` | Kernel computes HMAC itself, provisioned key, no defaults |
| Python frame never parsed by Rust | Canonical frame spec, parser, cross-language wire test vector |
| Hardcoded keys in source (compromised on publish) | Keys from environment/secure storage; draft keys explicitly refused |
| Sandbox held the bus signing key | Separation of duties: proposer / signer / kernel |
| Sensor timestamps ignored; O2 unchecked | Freshness + disagreement + bounds on both channels |
| First reconcile always watchdog-expired; gap = stuck forever | Boot sets watchdog; gap escalates, fresh sensors + human recover |
| State mutated before post-check | Project-validate-commit |
| Recorder: deletion undetected, torn tail crashed boot | Prev-hash linkage verified; torn tail truncated + reported |
| "Don't boost oxygen" proposed a boost | Negation/question-safe intent parsing |
| Seq reset on reboot | Persistent seq counter both ends |
| Compliance matrix claimed DO-178C/NASA conformance | Reframed as design targets; no certification claimed |

## Standards alignment (design targets, not certification)

| Practice | Where it shows up | Reference |
|---|---|---|
| Memory safety, no dynamic allocation | `#![no_std]`, `#![forbid(unsafe_code)]`, fixed-size types | NASA Power of Ten |
| Deterministic numerics | Fixed-point i32 (kPa×1000), u16 basis points | NPR 7150.2 style |
| Bounded execution, watchdogs | Bounded loops, TTL, watchdog + sensor-age limits | DO-178C style |
| Redundancy & plausibility | TMR median, disagreement thresholds | DO-254 / IEC 61508 style |
| Authentication & replay protection | HMAC-SHA256, monotonic seq, constant-time compare | NIST SP 800-193 style |
| AI isolation & safe abstention | Keyless proposer, margin-based confidence, abstention | — |
| Forensic recording | Hash-linked HMAC JSONL, fsync, boot verification | — |

## V2 critical-requirements closure

SafeHold blocks every actuating action (mode-matrix tested); sensor
timestamps/O2/staleness validated on both channels; embedded demo keys
replaced by hardware-protected credential loading (systemd credentials /
0600 files, draft keys refused); audit continuity verified by prev-hash
linkage **and** record sequence; checked fixed-point arithmetic with
release overflow checks; confidence is an evidence-derived bound the
kernel independently ceilings from its own sensor spread/freshness;
missing telemetry stays unknown (None) and inhibits actuation; accepted
commands stay pending until sensors physically confirm, else SafeHold;
proposer/signer isolation is OS-level (deploy/ systemd units, separate
users, keyless proposer); requirements/hazards/traceability/assurance
lifecycle documented in `../assurance/`, with independent evaluation as
an explicit open gate.

## Test

```bash
cargo test            # kernel + SHA/HMAC vectors + Python wire vector
cargo test --release  # overflow checks on
python3 -m unittest discover -s ../tests -v
```

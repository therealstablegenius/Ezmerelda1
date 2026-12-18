# Ezmerelda Mission Assistant — hardened upgrade

Howard Rice · Ezmerelda (AXIOM0 → Ollama → Ezmerelda)

The model proposes. A deterministic zero-trust gate disposes. The model
never touches the bus directly.

**Simulation only.** No hardware drivers. Do not wire this to real
life-support, vehicle, or ordnance systems. Ordnance is not on the
allowlist at all — there is no code path that actuates it.

## What this adds to Ezmerelda

- **Deterministic safety gate** between Ollama tool calls and any bus
  execution: allowlist only (`life_support.vent_atmosphere`,
  `life_support.boost_o2`), bounded step (≤ 2 kPa), the *resulting*
  state must stay inside the envelope (cabin ≥ 95 kPa, O2 ≤ 110 kPa),
  per-action 30 s cooldown, and a physical-ARM style interlock —
  disarmed by default, mirroring Ezmerelda Prime's GPIO17 ARM switch.
- **Hash-chained audit log** (flight recorder): sequenced, persistent
  JSONL, verifiable on load; tampering is detected and refused.
- **Proactive awareness**: threshold alerts once per crossing, reset on
  recovery, and never claims an actuation it did not perform.
- **Offline fallback** when Ollama is unreachable, with negation and
  question safety ("don't vent" / "should we vent?" never actuate).
- **Strict model-output schema**: malformed JSON from the model is a
  safe refusal, never a crash and never an execution.
- **Truthful speech**: spoken text is reconciled with the gate outcome;
  a blocked command is announced as blocked.
- Local-first: Ollama on `127.0.0.1:11434`, default model
  `llama3.2:1b` (Pi 5 sized), temperature 0, capped output.

## Fixes over the original draft

| Draft flaw | Fix |
|---|---|
| `vent(1000)` approved (unbounded value) | Step bound + resulting-state envelope |
| `boost_o2(-50)` approved | Positive finite values only |
| String/NaN value crashed the gate | Strict schema, safe denial |
| "don't vent" triggered a vent | Negation/question-safe fallback |
| Audit chain memory-only, never verified | Persistent JSONL + `verify()` + tamper refusal |
| Daemon mutated pressure forever, claimed "sealing bulkheads" | Telemetry changes only via trusted update or gated execution; alerts report, never fake actuation |
| Check-then-execute race with daemon | Lock around verify + execute |
| Model could say "venting" while blocked | Speech reconciled with gate outcome |
| 3 s Ollama timeout (always fallback on Pi) | 30 s configurable, Pi-sized default model |
| Unbounded memory / recorder | Bounded episodic memory; audit is append-only on disk |

## Run (simulation)

```bash
python3 -m ezmerelda_mission          # disarmed: commands blocked
EZMERELDA_ARM=1 python3 -m ezmerelda_mission   # simulation ARM
EZMERELDA_AUDIT_PATH=./audit.jsonl EZMERELDA_ARM=1 python3 -m ezmerelda_mission
python3 -m unittest discover -s tests -v
```

## Where this fits

Ezmerelda Prime v1.1.0 (Pi 5 vehicle telemetry) already gates vehicle
commands behind trusted hardware state, verified mappings, and a
physical ARM switch, with the LLM read-only. This mission module is the
same doctrine generalized: any future Ezmerelda surface that lets a
model propose actions (Guardian, Broadcast, ELI, retail/hotel tenants)
puts this gate + audit chain between the proposal and the act.

## AXIOM0 safety kernel + advisory bridge

`../axiom0_kernel/` is the Rust (no_std, no unsafe) deterministic kernel
this doctrine hardens into: TMR sensor reconciliation, HMAC-authenticated
canonical frames, mode/ARM/human gates, replay defense, latching
SafeHold/EmergencyShutdown. `bridge.py` is the keyless Ezmerelda proposer,
the separate human-authorized signer, and the HMAC-signed flight
recorder. See `../axiom0_kernel/README.md` for the architecture, the
fix table, and the standards-alignment notes (design targets, no
certification claimed).

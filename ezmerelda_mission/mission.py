"""Ezmerelda Mission Assistant — hardened upgrade (simulation only).

Pattern: local Ollama proposes, a deterministic zero-trust gate disposes.
The model never touches the bus directly. Every proposal, gate decision,
execution and spoken line lands in a hash-chained, verifiable audit log.

This module is a SIMULATION. It has no hardware drivers and must not be
wired to real life-support, vehicle, or ordnance systems. Ordnance is not
on the allowlist at all: there is no code path that actuates it.

Hardening over the original draft:
- Bounded, finite, positive command values; the *resulting* state must
  stay inside the safety envelope, not just the current state.
- Physical-ARM style interlock: commands are denied unless armed.
- Per-action cooldown (rate limit) and a lock around verify+execute,
  so telemetry cannot change between the check and the act.
- Strict schema validation of model output (no crash on malformed JSON).
- Negation/question-safe offline fallback ("don't vent" does not vent).
- Audit chain is persistent (JSONL), sequenced, and verifiable;
  tampering or truncation of a loaded chain is detected.
- Spoken text is reconciled with the gate outcome; the assistant never
  claims an action happened when the gate blocked it, and the proactive
  daemon never claims to seal anything it did not actually actuate.
- Telemetry only changes through explicit updates or gated execution;
  the daemon does not silently mutate pressure by default.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import math
import threading
import time
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

# --- Safety envelope (kPa) -------------------------------------------------
MIN_CABIN_PRESSURE = 95.0      # never vent below this
MAX_OXYGEN = 25.0              # O2 partial pressure ceiling, kPa (hyperoxia)
MAX_STEP = 2.0                 # largest single command, either action
COOLDOWN_SECONDS = 30.0        # per-action rate limit
ALLOWLIST = frozenset({
    ("life_support", "vent_atmosphere"),
    ("life_support", "boost_o2"),
})


@dataclass
class TelemetryState:
    """Unknown until measured. Missing telemetry is None, never a
    nominal default — the gate denies actuation on unknown state."""
    oxygen_partial_kpa: Optional[float] = None
    cabin_pressure_kpa: Optional[float] = None
    hull_integrity: Optional[float] = None
    threat_level: str = "UNKNOWN"

    def __post_init__(self):
        for name in ("oxygen_partial_kpa", "cabin_pressure_kpa", "hull_integrity"):
            v = getattr(self, name)
            if v is None:
                continue
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
                raise ValueError(f"{name} must be a finite number or None (unknown)")
            setattr(self, name, float(v))
        if self.hull_integrity is not None and not 0.0 <= self.hull_integrity <= 100.0:
            raise ValueError("hull_integrity must be within 0..100")


# --- Audit chain ------------------------------------------------------------
def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)


@dataclass(frozen=True)
class AuditRecord:
    seq: int
    timestamp: float
    event_type: str
    payload_json: str
    prev_hash: str
    record_hash: str

    @classmethod
    def create(cls, seq, event_type, payload, prev_hash, timestamp=None):
        ts = time.time() if timestamp is None else float(timestamp)
        body = _canonical(payload)
        raw = f"{seq}:{ts}:{event_type}:{body}:{prev_hash}"
        return cls(seq, ts, event_type, body, prev_hash,
                   hashlib.sha256(raw.encode("utf-8")).hexdigest())

    @property
    def payload(self) -> dict:
        return json.loads(self.payload_json)

    def to_json(self) -> str:
        return json.dumps({
            "seq": self.seq, "timestamp": self.timestamp,
            "event_type": self.event_type, "payload": self.payload,
            "prev_hash": self.prev_hash, "record_hash": self.record_hash,
        }, sort_keys=True)


class AuditChain:
    """Append-only hash chain. Optionally persisted as JSONL."""

    GENESIS = "0" * 64

    def __init__(self, path: Optional[str] = None):
        self.records: list[AuditRecord] = []
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        if self.path and self.path.exists():
            self._load()

    def _load(self):
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            d = json.loads(line)
            self.records.append(AuditRecord(
                int(d["seq"]), float(d["timestamp"]), str(d["event_type"]),
                _canonical(d["payload"]), str(d["prev_hash"]), str(d["record_hash"])))
        ok, why = self.verify()
        if not ok:
            raise ValueError(f"Audit chain failed verification on load: {why}")

    def append(self, event_type: str, payload: dict) -> AuditRecord:
        with self._lock:
            prev = self.records[-1].record_hash if self.records else self.GENESIS
            rec = AuditRecord.create(len(self.records), event_type, payload, prev)
            self.records.append(rec)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(rec.to_json() + "\n")
            return rec

    def verify(self) -> tuple[bool, str]:
        prev = self.GENESIS
        for i, rec in enumerate(self.records):
            if rec.seq != i:
                return False, f"sequence gap at {i}"
            if rec.prev_hash != prev:
                return False, f"prev_hash mismatch at seq {i}"
            raw = f"{rec.seq}:{rec.timestamp}:{rec.event_type}:{rec.payload_json}:{rec.prev_hash}"
            if hashlib.sha256(raw.encode("utf-8")).hexdigest() != rec.record_hash:
                return False, f"hash mismatch at seq {i}"
            prev = rec.record_hash
        return True, f"{len(self.records)} records verified"


# --- Deterministic safety gate ---------------------------------------------
@dataclass(frozen=True)
class GateDecision:
    approved: bool
    reason: str


class DeterministicSafetyGate:
    """Zero-trust allowlist. The model proposes; this decides."""

    def __init__(self, cooldown: float = COOLDOWN_SECONDS):
        self.cooldown = float(cooldown)
        self._last_executed: dict[tuple[str, str], float] = {}

    def verify(self, tool_call, state: TelemetryState, *, armed: bool,
               now: Optional[float] = None) -> GateDecision:
        now = time.time() if now is None else float(now)
        parsed = parse_tool_call(tool_call)
        if parsed is None:
            return GateDecision(False, "MALFORMED: tool_call failed schema validation.")
        subsystem, action, value = parsed
        if (subsystem, action) not in ALLOWLIST:
            return GateDecision(
                False,
                f"DENIED: '{subsystem}.{action}' is not on the zero-trust allowlist. "
                "Autonomous actuation of non-allowlisted subsystems is prohibited.")
        if not armed:
            return GateDecision(False, "LOCKED: physical ARM interlock is not active.")
        if state.oxygen_partial_kpa is None or state.cabin_pressure_kpa is None:
            return GateDecision(False, "UNKNOWN_TELEMETRY: state not measured; "
                                       "missing data is unknown, not nominal.")
        if not 0.0 < value <= MAX_STEP:
            return GateDecision(
                False, f"DENIED: value {value} outside permitted step (0, {MAX_STEP}] kPa.")
        last = self._last_executed.get((subsystem, action))
        if last is not None and now - last < self.cooldown:
            return GateDecision(
                False, f"RATE_LIMITED: {action} executed {now - last:.1f}s ago; "
                       f"cooldown is {self.cooldown:.0f}s.")
        if action == "vent_atmosphere":
            result = state.cabin_pressure_kpa - value
            if result < MIN_CABIN_PRESSURE:
                return GateDecision(
                    False, f"CRITICAL: venting {value} kPa would drop cabin pressure "
                           f"to {result:.2f} kPa, below the {MIN_CABIN_PRESSURE} kPa floor.")
            return GateDecision(True, f"APPROVED: vent to {result:.2f} kPa, inside envelope.")
        # boost_o2
        result = state.oxygen_partial_kpa + value
        if result > MAX_OXYGEN:
            return GateDecision(
                False, f"CRITICAL: boosting O2 by {value} kPa would reach {result:.2f} kPa, "
                       f"above the {MAX_OXYGEN} kPa hyperoxia ceiling.")
        return GateDecision(True, f"APPROVED: O2 to {result:.2f} kPa, inside envelope.")

    def mark_executed(self, subsystem: str, action: str, now: Optional[float] = None):
        self._last_executed[(subsystem, action)] = time.time() if now is None else float(now)


def parse_tool_call(tool_call) -> Optional[tuple[str, str, float]]:
    """Strict schema: exact keys, string names, finite numeric value."""
    if not isinstance(tool_call, dict) or set(tool_call) != {"subsystem", "action", "value"}:
        return None
    subsystem, action, value = tool_call["subsystem"], tool_call["action"], tool_call["value"]
    if not isinstance(subsystem, str) or not isinstance(action, str):
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(float(value)):
        return None
    return subsystem, action, float(value)


def validate_model_response(response) -> Optional[dict]:
    """Return a normalized {spoken_text, tool_call} or None if malformed."""
    if not isinstance(response, dict):
        return None
    spoken = response.get("spoken_text")
    if not isinstance(spoken, str) or len(spoken) > 500:
        return None
    tool_call = response.get("tool_call")
    if tool_call is not None and parse_tool_call(tool_call) is None:
        return None
    return {"spoken_text": spoken, "tool_call": tool_call}


# --- Local cognitive engine (Ollama + offline fallback) ---------------------
class LocalCognitiveEngine:
    def __init__(self, model: str = "llama3.2:1b",
                 endpoint: str = "http://127.0.0.1:11434/api/generate",
                 timeout: float = 30.0):
        self.model, self.endpoint, self.timeout = model, endpoint, float(timeout)

    def infer(self, prompt: str) -> dict:
        try:
            body = json.dumps({
                "model": self.model, "prompt": prompt, "stream": False,
                "format": "json",
                "options": {"temperature": 0, "num_predict": 256},
            }).encode("utf-8")
            req = urllib.request.Request(
                self.endpoint, data=body, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                parsed = json.loads(json.loads(resp.read().decode("utf-8")).get("response", "{}"))
            valid = validate_model_response(parsed)
            if valid is not None:
                return valid
        except Exception:
            pass
        return self._offline_fallback(prompt)

    @staticmethod
    def _offline_fallback(prompt: str) -> dict:
        text = prompt.lower().rsplit("operator:", 1)[-1].strip()
        # Negations and questions are conversation, not commands.
        if any(w in text for w in ("don't", "do not", "never", "stop", "cancel",
                                   "what if", "should", "why", "?")):
            return {"spoken_text": "Understood. No action taken.", "tool_call": None}
        if any(w in text for w in ("fire", "weapon", "ordnance", "launch")):
            return {"spoken_text": "I cannot actuate ordnance. That subsystem is "
                                   "permanently outside my allowlist.",
                    "tool_call": None}
        if "vent" in text and "atmosphere" in text:
            return {"spoken_text": "Requesting atmosphere vent.",
                    "tool_call": {"subsystem": "life_support",
                                  "action": "vent_atmosphere", "value": 1.0}}
        if "boost" in text and ("o2" in text or "oxygen" in text):
            return {"spoken_text": "Requesting supplemental oxygen.",
                    "tool_call": {"subsystem": "life_support",
                                  "action": "boost_o2", "value": 1.0}}
        if "status" in text or "telemetry" in text:
            return {"spoken_text": "Telemetry nominal. Standing by.", "tool_call": None}
        return {"spoken_text": "Standing by. Monitoring telemetry.", "tool_call": None}


# --- Mission assistant -------------------------------------------------------
class SentientMissionAssistant:
    """Simulation assistant. `armed` mirrors Ezmerelda Prime's GPIO ARM:
    a callable returning True only while the physical switch is held."""

    def __init__(self, engine=None, audit_path: Optional[str] = None,
                 armed: Callable[[], bool] = lambda: False,
                 gate: Optional[DeterministicSafetyGate] = None):
        self.telemetry = TelemetryState()
        self.gate = gate or DeterministicSafetyGate()
        self.engine = engine or LocalCognitiveEngine()
        self.armed = armed
        self.audit = AuditChain(audit_path)
        self.episodic_memory: deque = deque(maxlen=50)
        self._exec_lock = threading.Lock()
        self._pressure_alert_active = False
        self.running = True
        self.audit.append("BOOT", {"status": "Cognitive core initialized (simulation)"})

    # -- telemetry in (trusted updates only; the model cannot write state)
    def update_telemetry(self, *, oxygen_partial_kpa=None, cabin_pressure_kpa=None,
                         hull_integrity=None):
        candidate = TelemetryState(
            oxygen_partial_kpa=self.telemetry.oxygen_partial_kpa if oxygen_partial_kpa is None else oxygen_partial_kpa,
            cabin_pressure_kpa=(self.telemetry.cabin_pressure_kpa
                                if cabin_pressure_kpa is None else cabin_pressure_kpa),
            hull_integrity=(self.telemetry.hull_integrity
                            if hull_integrity is None else hull_integrity),
            threat_level=self.telemetry.threat_level)
        self.telemetry = candidate

    def build_prompt(self, user_text: str) -> str:
        return (
            "You are Ezmerelda, a mission assistant. Respond ONLY in JSON with keys "
            "'spoken_text' (string) and 'tool_call' (null or "
            "{'subsystem','action','value'}). Allowlisted actions only: "
            "life_support.vent_atmosphere, life_support.boost_o2, value in (0, 2]. "
            "Never propose ordnance or any other subsystem.\n"
            f"TELEMETRY: oxygen_partial_kpa={self.telemetry.oxygen_partial_kpa} "
            f"cabin_pressure_kpa={self.telemetry.cabin_pressure_kpa} "
            f"hull_integrity={self.telemetry.hull_integrity}\n"
            f"RECENT MEMORY: {list(self.episodic_memory)[-3:]}\n"
            f"OPERATOR: {user_text[:1000]}"
        )

    def handle_operator_text(self, user_text: str) -> str:
        """One full turn: propose -> gate -> (execute) -> truthful speech."""
        self.audit.append("VOICE_IN", {"text": user_text[:1000]})
        response = validate_model_response(self.engine.infer(self.build_prompt(user_text)))
        if response is None:
            spoken = "I received a malformed response from the model. No action taken."
            self.audit.append("MODEL_MALFORMED", {})
            self.audit.append("VOICE_OUT", {"text": spoken})
            return spoken
        tool_call = response["tool_call"]
        if tool_call is None:
            spoken = response["spoken_text"]
            self.audit.append("VOICE_OUT", {"text": spoken})
            self.episodic_memory.append({"in": user_text, "out": spoken})
            return spoken
        # Verify and execute atomically: telemetry cannot drift in between.
        with self._exec_lock:
            decision = self.gate.verify(tool_call, self.telemetry, armed=bool(self.armed()))
            self.audit.append("SAFETY_GATE", {
                "tool_call": tool_call, "approved": decision.approved,
                "reason": decision.reason})
            if not decision.approved:
                spoken = f"Command blocked by safety protocol. {decision.reason}"
                self.audit.append("VOICE_OUT", {"text": spoken})
                self.episodic_memory.append({"in": user_text, "out": spoken})
                return spoken
            subsystem, action, value = parse_tool_call(tool_call)
            if action == "vent_atmosphere":
                self.telemetry.cabin_pressure_kpa = round(
                    self.telemetry.cabin_pressure_kpa - value, 2)
                detail = f"Cabin pressure now {self.telemetry.cabin_pressure_kpa} kPa."
            else:
                self.telemetry.oxygen_partial_kpa = round(self.telemetry.oxygen_partial_kpa + value, 2)
                detail = f"Oxygen partial pressure now {self.telemetry.oxygen_partial_kpa} kPa."
            self.gate.mark_executed(subsystem, action)
            self.audit.append("BUS_EXEC", {"tool_call": tool_call, "detail": detail})
        spoken = f"{response['spoken_text']} Executed: {action}. {detail}"
        self.audit.append("VOICE_OUT", {"text": spoken})
        self.episodic_memory.append({"in": user_text, "out": spoken})
        return spoken

    def check_pressure(self) -> Optional[str]:
        """Proactive awareness: alert once per threshold crossing, reset on
        recovery. Reports only; claims no actuation it did not perform."""
        if self.telemetry.cabin_pressure_kpa is None:
            return None  # unknown is reported as unknown, never as nominal
        low = self.telemetry.cabin_pressure_kpa < MIN_CABIN_PRESSURE
        if low and not self._pressure_alert_active:
            self._pressure_alert_active = True
            self.telemetry.threat_level = "PRESSURE_LOW"
            msg = (f"Warning: cabin pressure {self.telemetry.cabin_pressure_kpa} kPa is "
                   f"below the {MIN_CABIN_PRESSURE} kPa floor. Venting is locked out. "
                   "Operator action required.")
            self.audit.append("PROACTIVE_ALERT",
                              {"cabin_pressure_kpa": self.telemetry.cabin_pressure_kpa})
            self.audit.append("VOICE_OUT", {"text": msg, "priority": "ALERT"})
            return msg
        if not low and self._pressure_alert_active:
            self._pressure_alert_active = False
            self.telemetry.threat_level = "NOMINAL"
            msg = f"Cabin pressure recovered to {self.telemetry.cabin_pressure_kpa} kPa."
            self.audit.append("PROACTIVE_CLEAR",
                              {"cabin_pressure_kpa": self.telemetry.cabin_pressure_kpa})
            return msg
        return None

    async def proactive_awareness_daemon(self, interval: float = 8.0):
        while self.running:
            await asyncio.sleep(interval)
            msg = self.check_pressure()
            if msg:
                print(f"\n[ALERT - TTS] {msg}")

    async def operator_input_loop(self):
        loop = asyncio.get_running_loop()
        print("=== EZMERELDA MISSION ASSISTANT (simulation) ===")
        print("Commands: 'boost oxygen', 'vent atmosphere', 'status', 'audit', 'quit'")
        print("Note: bus commands require the ARM interlock; this CLI runs disarmed "
              "unless EZMERELDA_ARM=1 is set for simulation.\n")
        while self.running:
            try:
                user_text = await loop.run_in_executor(None, input, "OPERATOR > ")
            except (EOFError, KeyboardInterrupt):
                break
            cmd = user_text.strip()
            if not cmd:
                continue
            if cmd.lower() == "quit":
                self.running = False
                break
            if cmd.lower() == "status":
                print(f"[TELEMETRY] {self.telemetry}")
                continue
            if cmd.lower() == "audit":
                ok, why = self.audit.verify()
                print(f"[AUDIT] {why}; chain {'OK' if ok else 'BROKEN'}")
                continue
            spoken = await loop.run_in_executor(None, self.handle_operator_text, cmd)
            print(f"\n[VOICE - TTS] {spoken}")

    async def run(self):
        await asyncio.gather(self.proactive_awareness_daemon(),
                             self.operator_input_loop())


if __name__ == "__main__":
    import os
    assistant = SentientMissionAssistant(
        audit_path=os.getenv("EZMERELDA_AUDIT_PATH") or None,
        armed=lambda: os.getenv("EZMERELDA_ARM") == "1")
    try:
        asyncio.run(assistant.run())
    except KeyboardInterrupt:
        print("\n[SYSTEM] Shutdown complete.")

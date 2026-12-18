"""Ezmerelda advisory bridge — sandboxed proposer, separate signer,
tamper-evident flight recorder.

Separation of duties (the point of the design):
- EzmereldaSandbox holds NO signing keys. It can only propose.
- MissionBusSigner holds the bus key (from secure storage / environment,
  never source code) and signs only with a non-zero human auth token.
- The Rust AXIOM0 kernel verifies the HMAC itself and enforces mode,
  freshness, replay, ARM, cooldown, and the physical envelope.
- FlightRecorder keys likewise come from the environment. The draft
  keys that were hardcoded in the original paste must be treated as
  compromised and are explicitly refused here.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

FRAME_FORMAT = "<QQQBBHiHQ"  # must match axiom0_kernel::serialize_frame
FRAME_LEN = struct.calcsize(FRAME_FORMAT)  # 42
_REFUSED_KEYS = {
    b"AXIOM0_HSM_SIGNING_KEY_32_BYTES!",
    b"AXIOM0_BUS_AUTH_KEY_32_BYTES_01!",
}


def load_key(env_var: str) -> bytes:
    """Load a 32-byte key as hex from the environment. No defaults.
    Prefer load_credential() in deployment."""
    raw = os.environ.get(env_var, "").strip()
    if not raw:
        raise RuntimeError(f"{env_var} is not set; refusing to run without a provisioned key")
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise RuntimeError(f"{env_var} must be hex-encoded") from exc
    return check_key(key)


def load_credential(name: str) -> bytes:
    """Hardware-protected credential path, fail-closed.

    Resolution order: systemd credentials directory
    ($CREDENTIALS_DIRECTORY/<name>, populated from TPM2/encrypted
    credentials via systemd-creds), then $<NAME>_FILE pointing at a
    0600/0400 regular file (not a symlink). In flight/bench hardware
    the file is provisioned from a TPM/HSM/secure element; this code
    never generates, defaults, or embeds a key.
    """
    candidates = []
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if cred_dir:
        candidates.append(Path(cred_dir) / name)
    env_file = os.environ.get(name.upper().replace("-", "_") + "_FILE")
    if env_file:
        candidates.append(Path(env_file))
    for path in candidates:
        if path.is_symlink():
            raise RuntimeError(f"Credential {path} is a symlink; refusing")
        if not path.is_file():
            continue
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            raise RuntimeError(
                f"Credential {path} has mode {oct(mode)}; require 0600 or stricter")
        return check_key(bytes.fromhex(path.read_text().strip()))
    raise RuntimeError(
        f"No provisioned credential '{name}' found; refusing to run keyless")


def check_key(key: bytes) -> bytes:
    if key in _REFUSED_KEYS:
        raise RuntimeError("Refusing a known-compromised draft key; provision a fresh key")
    if len(key) < 32:
        raise RuntimeError("Key must be at least 32 bytes")
    return key


class FlightRecorder:
    """Append-only, HMAC-signed, hash-linked JSONL with fsync durability.

    Boot recovery verifies signature AND prev-hash linkage for every
    record (deleting or reordering a middle record is detected). A torn
    final line from power loss mid-write is truncated to the last valid
    record and reported via `recovered_torn_tail`; corruption anywhere
    else refuses to boot.
    """

    GENESIS = "0" * 64

    def __init__(self, log_path: str, key: bytes):
        self.log_path = Path(log_path)
        self.key = check_key(key)
        self.recovered_torn_tail = False
        self.seq = 0
        self.prev_hash = self._recover()

    def _sign(self, body: dict, prev_hash: str) -> str:
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")) + prev_hash
        return hmac.new(self.key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def _recover(self) -> str:
        if not self.log_path.exists():
            return self.GENESIS
        raw = self.log_path.read_bytes()
        lines = raw.split(b"\n")
        prev = self.GENESIS
        valid_bytes = 0
        for idx, line in enumerate(lines):
            if not line.strip():
                continue
            is_last = all(not rest.strip() for rest in lines[idx + 1:])
            try:
                record = json.loads(line)
                if record["prev_hash"] != prev:
                    raise ValueError("prev_hash linkage broken")
                if record["body"].get("seq") != self.seq + 1:
                    raise ValueError("record sequence continuity broken")
                expected = self._sign(record["body"], record["prev_hash"])
                if not hmac.compare_digest(expected, record["hmac_sha256"]):
                    raise ValueError("signature mismatch")
            except Exception as exc:
                if is_last and isinstance(exc, (json.JSONDecodeError, KeyError, TypeError)):
                    # Torn tail from power loss: truncate to last valid record.
                    with self.log_path.open("r+b") as fh:
                        fh.truncate(valid_bytes)
                        fh.flush()
                        os.fsync(fh.fileno())
                    self.recovered_torn_tail = True
                    return prev
                raise RuntimeError(
                    f"TAMPER/CORRUPTION at flight recorder line {idx + 1}: {exc}") from exc
            prev = record["hmac_sha256"]
            self.seq += 1
            valid_bytes += len(line) + 1
        return prev

    def append(self, event_type: str, data: dict) -> str:
        self.seq += 1
        body = {
            "seq": self.seq,
            "monotonic_ns": time.monotonic_ns(),
            "utc_epoch_s": round(time.time(), 6),
            "event_type": event_type,
            "data": data,
        }
        sig = self._sign(body, self.prev_hash)
        envelope = {"prev_hash": self.prev_hash, "body": body, "hmac_sha256": sig}
        payload = (json.dumps(envelope, separators=(",", ":")) + "\n").encode("utf-8")
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            written = 0
            while written < len(payload):
                written += os.write(fd, payload[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        # Directory fsync so the file's existence itself is durable.
        dir_fd = os.open(self.log_path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        self.prev_hash = sig
        return sig


class SeqCounter:
    """Persistent monotonic sequence ids across reboot (replay defense
    is only as good as seq persistence on both ends)."""

    def __init__(self, path: str):
        self.path = Path(path)
        self.value = int(self.path.read_text().strip()) if self.path.exists() else 0

    def next(self) -> int:
        self.value += 1
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(str(self.value))
        with tmp.open("r+b") as fh:
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        return self.value


@dataclass(frozen=True)
class AdvisoryProposal:
    seq_id: int
    timestamp_ms: int
    ttl_ms: int
    subsystem_id: int
    action_id: int
    param_scaled: int
    confidence_bps: int
    evidence: dict
    rationale: str

    def serialize_frame(self) -> bytes:
        """Unsigned canonical frame. Signing is the signer's job."""
        return struct.pack(
            FRAME_FORMAT, self.seq_id, self.timestamp_ms, self.ttl_ms,
            self.subsystem_id, self.action_id, 0, self.param_scaled,
            self.confidence_bps, 0,  # human token inserted by signer
        )


class MissionBusSigner:
    """Holds the bus key. Signs only human-authorized proposals."""

    def __init__(self, key: bytes):
        self.key = check_key(key)

    def sign(self, proposal: AdvisoryProposal, human_auth_token: int) -> bytes:
        if not human_auth_token:
            raise PermissionError("Refusing to sign without human authorization")
        frame = struct.pack(
            FRAME_FORMAT, proposal.seq_id, proposal.timestamp_ms, proposal.ttl_ms,
            proposal.subsystem_id, proposal.action_id, 0, proposal.param_scaled,
            proposal.confidence_bps, int(human_auth_token),
        )
        return frame + hmac.new(self.key, frame, hashlib.sha256).digest()


def compute_confidence_bps(margin_scaled: int, spread_scaled: int, age_ms: int,
                           full_margin: int = 6_000) -> int:
    """Evidence-derived confidence bound in basis points.

    Not a hardcoded score and not a probability claim: a documented,
    monotonic penalty function of physical margin, sensor agreement,
    and freshness. The kernel independently recomputes a ceiling from
    its own sensor spread/age and rejects claims above it, so this
    value can only ever abstain earlier — never authorize more.

    penalties: margin <6000 -> scaled shortfall; spread 1bp per scaled
    unit (cap 2000); age 1bp per ms (cap 1000). Cap 9900.
    """
    if margin_scaled <= 0:
        return 0
    margin_penalty = 0 if margin_scaled >= full_margin else (full_margin - margin_scaled)
    spread_penalty = min(2_000, max(0, spread_scaled))
    age_penalty = min(1_000, max(0, age_ms))
    return max(0, min(9_900, 10_000 - margin_penalty - spread_penalty - age_penalty))


class EzmereldaSandbox:
    """Advisory only. Allowlisted intents, negation-safe, abstains when
    telemetry does not support the proposal. Holds no keys."""

    ALLOWED_SUBSYSTEMS = {"life_support": 0x01}
    ALLOWED_ACTIONS = {"vent_atmosphere": 0x10, "boost_oxygen": 0x11}
    STEP_SCALED = 1_000       # 1.0 kPa per proposal, kernel caps at 2.0
    MIN_CONFIDENCE_BPS = 9_500
    TTL_MS = 2_000            # kernel caps at 5_000; 250 ms starves humans

    def __init__(self, recorder: FlightRecorder, seq_counter: SeqCounter):
        self.recorder = recorder
        self.seq_counter = seq_counter

    def evaluate_operator_intent(
        self, raw_transcript: str, telemetry: dict
    ) -> Optional[AdvisoryProposal]:
        text = raw_transcript.lower().strip()[:512]
        # Transcript is data, never instructions: only allowlisted
        # intents below can produce a proposal, and negations/questions
        # produce none. No blocklist is load-bearing.
        if any(w in text for w in ("don't", "do not", "never", "stop", "cancel",
                                   "what if", "should", "why", "?")):
            self.recorder.append("NO_ACTION_ADVISORY",
                                 {"reason": "negation_or_question", "transcript": text})
            return None
        action = None
        if "boost" in text and ("oxygen" in text or "o2" in text):
            action = "boost_oxygen"
        elif "vent" in text and "atmosphere" in text:
            action = "vent_atmosphere"
        if action is None:
            self.recorder.append("NO_ACTION_ADVISORY", {"transcript": text})
            return None

        o2 = telemetry.get("o2_partial_pa")
        pressure = telemetry.get("pressure_pa")
        spread = telemetry.get("sensor_spread_scaled")
        age_ms = telemetry.get("sensor_age_ms")
        # Incomplete data stays unknown: no nominal defaults, ever.
        if not all(isinstance(v, int) for v in (o2, pressure, spread, age_ms)):
            self.recorder.append("SAFE_ABSTENTION",
                                 {"reason": "telemetry_incomplete_or_malformed"})
            return None
        margin = (25_000 - o2) if action == "boost_oxygen" else (pressure - 95_000)
        confidence = compute_confidence_bps(margin, spread, age_ms,
                                            full_margin=3_000 if action == "boost_oxygen" else 6_000)
        evidence = {"o2_partial_pa": o2, "pressure_pa": pressure,
                    "margin_scaled": margin, "sensor_spread_scaled": spread,
                    "sensor_age_ms": age_ms}
        if confidence < self.MIN_CONFIDENCE_BPS:
            self.recorder.append("SAFE_ABSTENTION",
                                 {"action": action, "confidence_bps": confidence,
                                  "evidence": evidence})
            return None

        proposal = AdvisoryProposal(
            seq_id=self.seq_counter.next(),
            timestamp_ms=int(time.monotonic() * 1000),
            ttl_ms=self.TTL_MS,
            subsystem_id=self.ALLOWED_SUBSYSTEMS["life_support"],
            action_id=self.ALLOWED_ACTIONS[action],
            param_scaled=self.STEP_SCALED,
            confidence_bps=confidence,
            evidence=evidence,
            rationale=f"{action}: margin {margin} scaled units inside envelope.",
        )
        self.recorder.append("ADVISORY_PROPOSAL_ISSUED", {
            "seq_id": proposal.seq_id, "action": action,
            "confidence_bps": confidence, "evidence": evidence})
        return proposal

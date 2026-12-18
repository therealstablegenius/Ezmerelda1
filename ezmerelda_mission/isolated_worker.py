"""OS-isolated Ezmerelda proposer + HSM client.

Honest scope: a spawned child process with rlimits, a scrubbed
environment, a unidirectional pipe, and a hard deadline is defense in
depth — it is not a security boundary by itself. The boundary is the
deployment: separate OS users, systemd sandboxing (deploy/*.service,
seccomp profile in deploy/seccomp-proposer.json), keyless proposer,
separate signer. This module never holds signing keys.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import multiprocessing as mp
import os
import select
import struct
import time
from typing import Optional

from .bridge import compute_confidence_bps


def temperature_scaled_confidence_bps(raw_logit: float, temperature: float,
                                      spread_pa: Optional[int],
                                      max_spread_pa: int = 1_500) -> int:
    """Temperature-scaled sigmoid penalized by sensor disagreement.

    A calibration *form*, not a calibrated probability: temperature must
    be fit on held-out bench data (ECE/reliability diagram) before the
    number means anything. Returns 0 on unknown spread. The kernel's
    evidence ceiling still bounds whatever this proposes.
    """
    if spread_pa is None or temperature <= 0 or not math.isfinite(raw_logit):
        return 0
    scaled = max(-20.0, min(20.0, raw_logit / temperature))
    base = 1.0 / (1.0 + math.exp(-scaled))
    ratio = min(1.0, max(0.0, spread_pa / float(max_spread_pa)))
    return int(round(base * (1.0 - 0.5 * ratio) * 10_000))


class HsmClient:
    """Length-prefixed JSON over a Unix socket/FD to an HSM daemon
    (TPM/PKCS#11 backed). Raw key never enters this process. Framing,
    partial reads/writes, timeout, and constant-time compare are all
    handled — the draft's single os.read/os.write was not."""

    def __init__(self, fd: int, timeout_s: float = 2.0):
        self.fd = fd
        self.timeout_s = timeout_s

    @classmethod
    def from_env(cls, env_var: str = "AXIOM0_HSM_FD") -> "HsmClient":
        raw = os.environ.get(env_var, "")
        if not raw.isdigit():
            raise EnvironmentError(
                f"{env_var} not set to an HSM file descriptor; embedded keys are prohibited")
        return cls(int(raw))

    def _round_trip(self, request: dict) -> dict:
        payload = json.dumps(request).encode("utf-8")
        frame = struct.pack(">I", len(payload)) + payload
        written = 0
        while written < len(frame):
            written += os.write(self.fd, frame[written:])
        header = self._read_exact(4)
        (length,) = struct.unpack(">I", header)
        if length > 65_536:
            raise RuntimeError("HSM response frame too large")
        return json.loads(self._read_exact(length))

    def _read_exact(self, n: int) -> bytes:
        chunks, remaining = [], n
        deadline = time.monotonic() + self.timeout_s
        while remaining:
            wait = deadline - time.monotonic()
            if wait <= 0 or not select.select([self.fd], [], [], wait)[0]:
                raise TimeoutError("HSM daemon did not respond in time")
            chunk = os.read(self.fd, remaining)
            if not chunk:
                raise RuntimeError("HSM daemon closed the connection")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def sign_hmac_sha256(self, key_slot: str, payload: bytes) -> bytes:
        resp = self._round_trip(
            {"op": "SIGN", "slot": key_slot, "data_hex": payload.hex()})
        return bytes.fromhex(resp["tag_hex"])

    def verify_hmac_sha256(self, key_slot: str, payload: bytes, tag: bytes) -> bool:
        expected = self.sign_hmac_sha256(key_slot, payload)
        return hmac.compare_digest(expected, tag)


def _apply_rlimits() -> dict:
    """Resource ceilings; reports what actually applied instead of
    silently pretending (the draft swallowed unshare failure)."""
    applied = {}
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
        applied["cpu_s"] = 5
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
        applied["as_mb"] = 512
        resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))
        applied["nofile"] = 16
    except Exception as exc:  # platform without rlimits
        applied["error"] = type(exc).__name__
    if hasattr(os, "unshare"):
        try:
            os.unshare(0x40000000)  # CLONE_NEWNET
            applied["net_namespace"] = True
        except (PermissionError, OSError):
            applied["net_namespace"] = False  # systemd unit provides it
    return applied


def _worker(conn, transcript: str, telemetry: dict, seq_id: int):
    # Scrub environment first: no credential env vars reach the proposer.
    for key in list(os.environ):
        if any(tok in key for tok in ("KEY", "TOKEN", "SECRET", "CREDENTIAL", "HSM")):
            del os.environ[key]
    sandbox = _apply_rlimits()
    text = transcript.lower().strip()[:512]
    o2 = telemetry.get("o2_partial_pa")
    pressure = telemetry.get("pressure_pa")
    spread = telemetry.get("sensor_spread_pa")
    age = telemetry.get("sensor_age_ms")
    if not all(isinstance(v, int) for v in (o2, pressure, spread, age)):
        conn.send({"status": "ABSTAIN_INCOMPLETE_TELEMETRY", "sandbox": sandbox})
        conn.close()
        return
    if any(w in text for w in ("don't", "do not", "never", "stop", "cancel",
                               "what if", "should", "why", "?")):
        conn.send({"status": "NO_ACTION", "sandbox": sandbox})
        conn.close()
        return
    action = None
    if "boost" in text and ("oxygen" in text or "o2" in text):
        action, action_id, margin, full = "boost_oxygen", 0x11, 25_000 - o2, 3_000
    elif "vent" in text and "atmosphere" in text:
        action, action_id, margin, full = "vent_atmosphere", 0x10, pressure - 95_000, 6_000
    if action is None:
        conn.send({"status": "NO_ACTION", "sandbox": sandbox})
        conn.close()
        return
    # Confidence is the minimum of the evidence bound and the
    # temperature-scaled form: either can abstain, neither can inflate.
    evidence_bps = compute_confidence_bps(margin, spread, age, full_margin=full)
    scaled_bps = temperature_scaled_confidence_bps(
        raw_logit=4.2 * (margin / float(full)), temperature=1.15, spread_pa=spread)
    confidence = min(evidence_bps, scaled_bps)
    if confidence < 9_500:
        conn.send({"status": "ABSTAIN_LOW_CONFIDENCE",
                   "confidence_bps": confidence, "sandbox": sandbox})
        conn.close()
        return
    conn.send({
        "status": "PROPOSAL", "seq_id": seq_id,
        "timestamp_ms": int(time.monotonic() * 1000), "ttl_ms": 2_000,
        "subsystem_id": 0x01, "action_id": action_id, "param_pa": 1_000,
        "confidence_bps": confidence, "sandbox": sandbox,
    })
    conn.close()


def evaluate_in_isolated_process(transcript: str, telemetry: dict, seq_id: int,
                                 timeout_s: float = 5.0) -> dict:
    ctx = mp.get_context("spawn")
    parent_conn, child_conn = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_worker, args=(child_conn, transcript, telemetry, seq_id))
    proc.start()
    child_conn.close()
    try:
        if parent_conn.poll(timeout_s):
            result = parent_conn.recv()
        else:
            proc.kill()
            result = {"status": "TIMEOUT_EXCEEDED"}
    finally:
        proc.join(timeout=1.0)
        if proc.is_alive():
            proc.kill()
            proc.join(timeout=1.0)
        parent_conn.close()
    return result

import hashlib
import hmac
import json
import socket
import struct
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ezmerelda_mission.isolated_worker import (
    HsmClient, evaluate_in_isolated_process,
    temperature_scaled_confidence_bps,
)

TELEMETRY = {"o2_partial_pa": 21300, "pressure_pa": 101300,
             "sensor_spread_pa": 0, "sensor_age_ms": 0}


class IsolatedWorkerTests(unittest.TestCase):
    def test_proposal_from_isolated_process(self):
        result = evaluate_in_isolated_process("boost oxygen", TELEMETRY, seq_id=7)
        self.assertEqual(result["status"], "PROPOSAL")
        self.assertEqual(result["action_id"], 0x11)
        self.assertGreaterEqual(result["confidence_bps"], 9500)

    def test_incomplete_and_negation_abstain(self):
        self.assertEqual(
            evaluate_in_isolated_process("boost oxygen", {}, 1)["status"],
            "ABSTAIN_INCOMPLETE_TELEMETRY")
        self.assertEqual(
            evaluate_in_isolated_process("don't boost oxygen", TELEMETRY, 2)["status"],
            "NO_ACTION")

    def test_temperature_scaling_abstains_on_unknown_spread(self):
        self.assertEqual(temperature_scaled_confidence_bps(5.0, 1.15, None), 0)
        self.assertGreater(
            temperature_scaled_confidence_bps(5.0, 1.15, 0),
            temperature_scaled_confidence_bps(5.0, 1.15, 1500))


class HsmClientTests(unittest.TestCase):
    def test_framed_round_trip_and_verify(self):
        key = bytes([9] * 32)
        client_sock, daemon_sock = socket.socketpair()

        def daemon():
            header = daemon_sock.recv(4)
            (length,) = struct.unpack(">I", header)
            payload = b""
            while len(payload) < length:
                payload += daemon_sock.recv(length - len(payload))
            req = json.loads(payload)
            tag = hmac.new(key, bytes.fromhex(req["data_hex"]), hashlib.sha256).digest()
            resp = json.dumps({"tag_hex": tag.hex()}).encode()
            daemon_sock.sendall(struct.pack(">I", len(resp)) + resp)

        thread = threading.Thread(target=daemon, daemon=True)
        thread.start()
        client = HsmClient(client_sock.fileno())
        tag = client.sign_hmac_sha256("SLOT_BUS", b"frame-bytes")
        self.assertEqual(
            tag, hmac.new(key, b"frame-bytes", hashlib.sha256).digest())
        thread.join(timeout=2)
        client_sock.close()
        daemon_sock.close()


if __name__ == "__main__":
    unittest.main()

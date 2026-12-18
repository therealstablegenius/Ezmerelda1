import json
import math
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ezmerelda_mission.mission import (
    AuditChain, DeterministicSafetyGate, LocalCognitiveEngine,
    SentientMissionAssistant, TelemetryState, validate_model_response,
)


def vent(v):
    return {"subsystem": "life_support", "action": "vent_atmosphere", "value": v}


def boost(v):
    return {"subsystem": "life_support", "action": "boost_o2", "value": v}


class GateTests(unittest.TestCase):
    def setUp(self):
        self.gate = DeterministicSafetyGate(cooldown=30)
        self.state = TelemetryState(oxygen_partial_kpa=21.3, cabin_pressure_kpa=101.3, hull_integrity=99.8)

    def test_approved_inside_envelope_when_armed(self):
        self.assertTrue(self.gate.verify(vent(1.0), self.state, armed=True).approved)
        self.assertTrue(self.gate.verify(boost(1.0), self.state, armed=True).approved)

    def test_disarmed_denies_everything(self):
        self.assertFalse(self.gate.verify(vent(1.0), self.state, armed=False).approved)

    def test_unbounded_vent_denied(self):  # original draft approved vent(1000)
        self.assertFalse(self.gate.verify(vent(1000.0), self.state, armed=True).approved)

    def test_negative_and_zero_denied(self):  # original approved boost(-50)
        self.assertFalse(self.gate.verify(boost(-50.0), self.state, armed=True).approved)
        self.assertFalse(self.gate.verify(vent(0.0), self.state, armed=True).approved)

    def test_resulting_state_must_stay_in_envelope(self):
        low = TelemetryState(oxygen_partial_kpa=21.3, cabin_pressure_kpa=95.5)
        self.assertFalse(self.gate.verify(vent(1.0), low, armed=True).approved)
        high = TelemetryState(oxygen_partial_kpa=24.5, cabin_pressure_kpa=101.3)
        self.assertFalse(self.gate.verify(boost(1.0), high, armed=True).approved)

    def test_ordnance_and_unknown_denied(self):
        for call in ({"subsystem": "ordnance", "action": "launch", "value": 1.0},
                     {"subsystem": "life_support", "action": "open_airlock", "value": 1.0}):
            self.assertFalse(self.gate.verify(call, self.state, armed=True).approved)

    def test_malformed_values_do_not_crash(self):  # original raised ValueError
        for bad in (vent("lots"), vent(None), vent(True), vent(math.inf),
                    vent(math.nan), "vent", None, {"subsystem": "life_support"}):
            self.assertFalse(self.gate.verify(bad, self.state, armed=True).approved)

    def test_cooldown_rate_limit(self):
        self.gate.mark_executed("life_support", "vent_atmosphere", now=1000.0)
        self.assertFalse(
            self.gate.verify(vent(1.0), self.state, armed=True, now=1005.0).approved)
        self.assertTrue(
            self.gate.verify(vent(1.0), self.state, armed=True, now=1031.0).approved)


class SchemaAndFallbackTests(unittest.TestCase):
    def test_malformed_model_output_rejected_not_crashing(self):
        for bad in ([], "hi", {"spoken_text": 42}, {"spoken_text": "x", "tool_call": "vent"},
                    {"spoken_text": "x" * 501, "tool_call": None}):
            self.assertIsNone(validate_model_response(bad))
        self.assertIsNotNone(validate_model_response(
            {"spoken_text": "ok", "tool_call": None}))

    def test_negation_and_questions_do_not_actuate(self):
        fb = LocalCognitiveEngine._offline_fallback
        for text in ("OPERATOR: don't vent the atmosphere",
                     "OPERATOR: should we vent atmosphere?",
                     "OPERATOR: never boost oxygen"):
            self.assertIsNone(fb(text)["tool_call"], text)

    def test_explicit_commands_parse(self):
        fb = LocalCognitiveEngine._offline_fallback
        self.assertEqual(fb("OPERATOR: vent atmosphere")["tool_call"]["action"],
                         "vent_atmosphere")
        self.assertEqual(fb("OPERATOR: boost oxygen")["tool_call"]["action"], "boost_o2")
        self.assertIsNone(fb("OPERATOR: fire the weapon")["tool_call"])


class AuditTests(unittest.TestCase):
    def test_chain_verifies_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / "audit.jsonl")
            chain = AuditChain(path)
            chain.append("BOOT", {"status": "ok"})
            chain.append("VOICE_IN", {"text": "status"})
            ok, _ = chain.verify()
            self.assertTrue(ok)
            # Reload from disk: persistence + verification on load.
            self.assertTrue(AuditChain(path).verify()[0])
            # Tamper with a stored payload: reload must refuse.
            lines = Path(path).read_text().splitlines()
            rec = json.loads(lines[1])
            rec["payload"] = {"text": "vent atmosphere"}
            lines[1] = json.dumps(rec)
            Path(path).write_text("\n".join(lines) + "\n")
            with self.assertRaises(ValueError):
                AuditChain(path)


class StubEngine:
    def __init__(self, response):
        self.response = response

    def infer(self, prompt):
        return self.response


class AssistantTests(unittest.TestCase):
    def test_blocked_command_spoken_truthfully_and_state_unchanged(self):
        a = SentientMissionAssistant(
            engine=StubEngine({"spoken_text": "Venting now.", "tool_call": vent(1.0)}),
            armed=lambda: False)
        a.update_telemetry(oxygen_partial_kpa=21.3, cabin_pressure_kpa=101.3)
        before = a.telemetry.cabin_pressure_kpa
        spoken = a.handle_operator_text("vent atmosphere")
        self.assertIn("blocked", spoken.lower())
        self.assertEqual(a.telemetry.cabin_pressure_kpa, before)

    def test_approved_command_executes_once_and_audits(self):
        a = SentientMissionAssistant(
            engine=StubEngine({"spoken_text": "Requesting vent.", "tool_call": vent(1.0)}),
            armed=lambda: True)
        a.update_telemetry(oxygen_partial_kpa=21.3, cabin_pressure_kpa=101.3)
        spoken = a.handle_operator_text("vent atmosphere")
        self.assertIn("Executed", spoken)
        self.assertAlmostEqual(a.telemetry.cabin_pressure_kpa, 100.3)
        self.assertTrue(a.audit.verify()[0])
        # Immediate repeat is rate-limited, state unchanged.
        spoken2 = a.handle_operator_text("vent atmosphere")
        self.assertIn("RATE_LIMITED", spoken2)
        self.assertAlmostEqual(a.telemetry.cabin_pressure_kpa, 100.3)

    def test_malformed_engine_output_is_safe(self):
        a = SentientMissionAssistant(engine=StubEngine(["not", "a", "dict"]),
                                    armed=lambda: True)
        self.assertIn("malformed", a.handle_operator_text("vent atmosphere").lower())

    def test_unknown_telemetry_blocks_actuation(self):
        a = SentientMissionAssistant(
            engine=StubEngine({"spoken_text": "Venting.", "tool_call": vent(1.0)}),
            armed=lambda: True)
        self.assertIn("UNKNOWN_TELEMETRY", a.handle_operator_text("vent atmosphere"))
        self.assertIsNone(a.check_pressure())

    def test_proactive_alert_once_and_reset(self):
        a = SentientMissionAssistant(engine=StubEngine(
            {"spoken_text": "ok", "tool_call": None}))
        self.assertIsNone(a.check_pressure())
        a.update_telemetry(cabin_pressure_kpa=90.0)
        self.assertIn("Warning", a.check_pressure())
        self.assertIsNone(a.check_pressure())  # no repeat spam
        a.update_telemetry(cabin_pressure_kpa=101.0)
        self.assertIn("recovered", a.check_pressure())
        self.assertEqual(a.telemetry.threat_level, "NOMINAL")


if __name__ == "__main__":
    unittest.main()

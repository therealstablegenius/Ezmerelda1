# Traceability — requirement → implementation → test

| Req | Implementation | Test evidence |
|---|---|---|
| REQ-MODE-01 | kernel `process_authenticated` mode gate, boot SafeHold | `boots_inhibited_and_recovers_with_human`, `safe_hold_blocks_every_actuating_action` |
| REQ-MODE-02 | `transition_mode` escalation-only, `recover_to_nominal` | `safe_hold_always_available_and_latching`, watchdog recovery test |
| REQ-MODE-03 | SafeHold arm before actuation gates | `safe_hold_always_available_and_latching` |
| REQ-SENS-01 | `reconcile_sensors` validity/freshness/TMR/bounds | `sensor_disagreement_stale_and_bounds` |
| REQ-SENS-02 | `Option` reconciled state, mission `TelemetryState` None | `unknown_telemetry_never_defaults_nominal`, `test_unknown_telemetry_blocks_actuation`, `test_incomplete_telemetry_abstains` |
| REQ-SENS-03 | watchdog in `reconcile_sensors` | `watchdog_gap_escalates_but_recovers` |
| REQ-AUTH-01 | `load_credential`, `check_key` refusals, deploy units | `test_draft_keys_refused`, `test_credential_file_permissions_enforced` |
| REQ-AUTH-02 | `hmac_sha256`, constant-time compare | RFC 4231 vector, `forged_mac_rejected_and_seq_not_consumed`, Python wire vector |
| REQ-AUTH-03 | human token + ARM gates | `human_and_arm_both_required` |
| REQ-REPLAY-01 | seq consumption, persisted `SeqCounter`, TTL/skew | `replay_rejected_even_after_rejection`, `expired_future_and_long_ttl_rejected`, `test_seq_persists_across_restart` |
| REQ-AUDIT-01 | `FlightRecorder` linkage + seq + torn-tail | `test_recorder_detects_deletion_and_tamper`, `test_recorder_recovers_torn_tail` |
| REQ-NUM-01 | checked arithmetic, overflow-checks release | `fuzz_random_wire_never_panics_or_breaks_invariants` (10k frames), envelope tests |
| REQ-UNC-01 | `compute_confidence_bps`, kernel `confidence_ceiling_bps` | `test_confidence_is_evidence_derived_not_hardcoded`, `confidence_cannot_exceed_sensor_evidence` |
| REQ-PHYS-01 | `PendingVerification`, confirmation deadline | `approved_boost_commits_and_chains`, `unconfirmed_actuation_faults_to_safe_hold` |
| REQ-ISO-01 | keyless sandbox, separate signer, deploy/*.service | `test_signer_requires_human_and_produces_wire`; unit review |
| REQ-ORD-01 | subsystem allowlist | `ordnance_has_no_path` |
| REQ-ENV-01 | step/cooldown/projected envelope | `envelope_step_and_cooldown_enforced` |

Independent verification status: tests are author-written. Independent
evaluation (separate reviewer, HIL bench, formal methods) is required
before any operational use and is tracked in ASSURANCE.md.

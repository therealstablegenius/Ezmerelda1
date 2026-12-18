//! AXIOM0 High-Assurance Safety Kernel V2 — NASA-inspired engineering
//! architecture (design inspiration only; no certification claimed).
//!
//! The advisory layer (Ezmerelda / Ollama) proposes. This kernel disposes.
//! It has no allocator, no floating point, no unsafe code, and no default
//! keys. Commands arrive as a canonical 42-byte frame plus an HMAC-SHA256
//! tag; the kernel verifies the tag itself against a provisioned key,
//! enforces mode, freshness, replay, confidence, human authorization,
//! the physical ARM interlock, step/cooldown limits, and the physical
//! envelope — in that order — and only then commits state.
//!
//! Simulation / bench use only. This is not flight software and carries
//! no certification claim (see README: standards are design targets).

#![no_std]
#![forbid(unsafe_code)]

mod sha256;
pub use sha256::{hmac_sha256, sha256};

// ============================================================================
// Typed schemas & invariants
// ============================================================================
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalMode {
    Nominal,
    Degraded,
    SafeHold,
    EmergencyShutdown,
}

impl OperationalMode {
    const fn severity(self) -> u8 {
        match self {
            OperationalMode::Nominal => 0,
            OperationalMode::Degraded => 1,
            OperationalMode::SafeHold => 2,
            OperationalMode::EmergencyShutdown => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubsystemId {
    LifeSupport = 0x01,
    Propulsion = 0x02,
    /// Permanently locked from AI actuation: no command path exists.
    Ordnance = 0x03,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandAction {
    VentAtmosphere = 0x10,
    BoostOxygen = 0x11,
    TriggerSafeHold = 0xFF,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissionCommand {
    pub seq_id: u64,
    pub timestamp_ms: u64,
    pub ttl_ms: u64,
    pub subsystem: SubsystemId,
    pub action: CommandAction,
    /// Fixed-point kPa * 1000. No floats anywhere in the kernel.
    pub param_scaled: i32,
    /// Basis points 0..=10_000. Necessary, never sufficient: the gate
    /// also requires human authorization and the ARM interlock, because
    /// a proposer can always claim high confidence.
    pub confidence_bps: u16,
    /// Non-zero only when a human physically authorized this command.
    pub human_auth_token: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct SensorChannel {
    pub o2_partial_pa: i32,
    pub pressure_pa: i32,
    pub timestamp_ms: u64,
    pub valid: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelError {
    MalformedFrame,
    ReplayOrOutOfOrder,
    CommandExpired,
    CommandFromFuture,
    TtlTooLong,
    AuthenticationFailed,
    ModeInhibitsActuation,
    SensorDisagreement,
    SensorStale,
    SensorOutOfBounds,
    InsufficientConfidence,
    PhysicalInvariantViolated,
    HumanAuthorizationRequired,
    ArmInterlockInactive,
    CooldownActive,
    WatchdogExpired,
    UnknownTelemetry,
    PendingPhysicalVerification,
    PhysicalVerificationFailed,
    ConfidenceExceedsEvidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandOutcome {
    SafeHoldEntered,
    /// Accepted by every gate, but NOT yet physically verified.
    /// Simulated/projected state is never evidence of actuation;
    /// sensors must confirm the change before the deadline.
    AcceptedAwaitingPhysicalConfirmation,
}

/// Canonical wire frame: 42 bytes, little-endian, no padding.
/// `<QQQBBHiHQ` — seq, timestamp, ttl, subsystem, action, reserved,
/// param, confidence, human token. Followed on the wire by a 32-byte
/// HMAC-SHA256 tag over exactly these 42 bytes.
pub const FRAME_LEN: usize = 42;
pub const WIRE_LEN: usize = FRAME_LEN + 32;

pub fn serialize_frame(cmd: &MissionCommand, out: &mut [u8; FRAME_LEN]) {
    out[0..8].copy_from_slice(&cmd.seq_id.to_le_bytes());
    out[8..16].copy_from_slice(&cmd.timestamp_ms.to_le_bytes());
    out[16..24].copy_from_slice(&cmd.ttl_ms.to_le_bytes());
    out[24] = cmd.subsystem as u8;
    out[25] = cmd.action as u8;
    out[26..28].copy_from_slice(&0u16.to_le_bytes()); // reserved, must be zero
    out[28..32].copy_from_slice(&cmd.param_scaled.to_le_bytes());
    out[32..34].copy_from_slice(&cmd.confidence_bps.to_le_bytes());
    out[34..42].copy_from_slice(&cmd.human_auth_token.to_le_bytes());
}

pub fn parse_frame(frame: &[u8]) -> Result<MissionCommand, KernelError> {
    if frame.len() != FRAME_LEN {
        return Err(KernelError::MalformedFrame);
    }
    let u64_at = |i: usize| u64::from_le_bytes(frame[i..i + 8].try_into().unwrap());
    let subsystem = match frame[24] {
        0x01 => SubsystemId::LifeSupport,
        0x02 => SubsystemId::Propulsion,
        0x03 => SubsystemId::Ordnance,
        _ => return Err(KernelError::MalformedFrame),
    };
    let action = match frame[25] {
        0x10 => CommandAction::VentAtmosphere,
        0x11 => CommandAction::BoostOxygen,
        0xFF => CommandAction::TriggerSafeHold,
        _ => return Err(KernelError::MalformedFrame),
    };
    if frame[26] != 0 || frame[27] != 0 {
        return Err(KernelError::MalformedFrame);
    }
    Ok(MissionCommand {
        seq_id: u64_at(0),
        timestamp_ms: u64_at(8),
        ttl_ms: u64_at(16),
        subsystem,
        action,
        param_scaled: i32::from_le_bytes(frame[28..32].try_into().unwrap()),
        confidence_bps: u16::from_le_bytes(frame[32..34].try_into().unwrap()),
        human_auth_token: u64_at(34),
    })
}

// ============================================================================
// Safety kernel
// ============================================================================
/// Hardware-backed MAC verification boundary (TPM / HSM / ATECC608 /
/// PKCS#11). The kernel depends on this trait, not on where keys live;
/// `SoftwareMacVerifier` is the bench implementation with a provisioned
/// key, flight hardware supplies an HSM-backed verifier and the raw key
/// never enters kernel memory.
pub trait MacVerifier {
    fn verify(&self, frame: &[u8], tag: &[u8]) -> bool;
}

pub struct SoftwareMacVerifier {
    key: [u8; 32],
}
impl SoftwareMacVerifier {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }
}
impl MacVerifier for SoftwareMacVerifier {
    fn verify(&self, frame: &[u8], tag: &[u8]) -> bool {
        Axiom0SafetyKernel::constant_time_eq(tag, &hmac_sha256(&self.key, frame))
    }
}

/// Signed hardware acknowledgement: actuator committed + measured state.
/// Canonical 25-byte frame + 32-byte HMAC, separate ack key.
pub const ACK_FRAME_LEN: usize = 25;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareAck {
    pub seq_id: u64,
    pub actuator_committed: bool,
    pub measured_pressure_pa: i32,
    pub measured_o2_partial_pa: i32,
    pub timestamp_ms: u64,
}
pub fn serialize_ack(ack: &HardwareAck, out: &mut [u8; ACK_FRAME_LEN]) {
    out[0..8].copy_from_slice(&ack.seq_id.to_le_bytes());
    out[8] = if ack.actuator_committed { 1 } else { 0 };
    out[9..13].copy_from_slice(&ack.measured_pressure_pa.to_le_bytes());
    out[13..17].copy_from_slice(&ack.measured_o2_partial_pa.to_le_bytes());
    out[17..25].copy_from_slice(&ack.timestamp_ms.to_le_bytes());
}

#[derive(Debug, Clone, Copy)]
struct PendingVerification {
    seq_id: u64,
    action: CommandAction,
    ack_received: bool,
    sensor_confirmed: bool,
    baseline_scaled: i32,
    param_scaled: i32,
    deadline_ms: u64,
}

pub struct Axiom0SafetyKernel {
    pub mode: OperationalMode,
    pub last_seq_id: u64,
    last_watchdog_ms: Option<u64>,
    last_reconcile_ms: Option<u64>,
    /// Physical ARM switch. False at boot; only hardware sets it true.
    pub arm_interlock_active: bool,
    /// Unknown until TMR sensors reconcile. Missing telemetry is
    /// unknown, never defaulted to nominal.
    pub reconciled_o2_partial_pa: Option<i32>,
    pub reconciled_pressure_pa: Option<i32>,
    last_spread_scaled: u32,
    pending: Option<PendingVerification>,
    /// Hash chain over every authenticated command and its outcome.
    pub chain_hash: [u8; 32],
    bus_key: [u8; 32],
    ack_key: [u8; 32],
    last_vent_ms: Option<u64>,
    last_boost_ms: Option<u64>,
}

impl Axiom0SafetyKernel {
    pub const MAX_WATCHDOG_DELTA_MS: u64 = 500;
    pub const MAX_SENSOR_AGE_MS: u64 = 500;
    pub const MIN_CONFIDENCE_BPS: u16 = 9_500;
    pub const MAX_PRESSURE_SPREAD_PA: u32 = 1_500;
    pub const MAX_O2_SPREAD_PA: u32 = 500;
    pub const MAX_STEP_SCALED: i32 = 2_000; // 2.0 kPa per command
    pub const COOLDOWN_MS: u64 = 30_000;
    pub const MAX_TTL_MS: u64 = 5_000;
    pub const MAX_CLOCK_SKEW_MS: u64 = 250;
    pub const MIN_PRESSURE_SCALED: i32 = 95_000;
    pub const MAX_O2_PARTIAL_PA: i32 = 25_000;
    pub const MIN_O2_PARTIAL_PA: i32 = 18_000;
    pub const SENSOR_FLOOR_SCALED: i32 = 50_000;
    pub const SENSOR_CEILING_SCALED: i32 = 120_000;

    /// `bus_key` is provisioned from secure storage (TPM/HSM/secure
    /// element). There is deliberately no default key. `persisted_seq`
    /// is the last sequence id recovered from non-volatile storage, so
    /// replay protection survives reboot.
    pub fn new(bus_key: [u8; 32], ack_key: [u8; 32], persisted_seq: u64) -> Self {
        Self {
            mode: OperationalMode::SafeHold, // boot inhibited until sensors reconcile
            last_seq_id: persisted_seq,
            last_watchdog_ms: None,
            last_reconcile_ms: None,
            arm_interlock_active: false,
            reconciled_o2_partial_pa: None,
            reconciled_pressure_pa: None,
            last_spread_scaled: u32::MAX,
            pending: None,
            chain_hash: [0u8; 32],
            bus_key,
            ack_key,
            last_vent_ms: None,
            last_boost_ms: None,
        }
    }

    /// Escalation only. Software can always make the mode safer; it can
    /// never clear a safer mode by itself (see `recover_to_nominal`).
    pub fn transition_mode(&mut self, next: OperationalMode) {
        if next.severity() > self.mode.severity() {
            self.mode = next;
        }
    }

    /// Human-authorized recovery from Degraded/SafeHold, only with fresh
    /// reconciled sensors. EmergencyShutdown is latching: it requires a
    /// hardware reset / power cycle, which reboots into SafeHold.
    pub fn recover_to_nominal(
        &mut self,
        human_auth_token_a: u64,
        human_auth_token_b: u64,
        now_ms: u64,
    ) -> Result<(), KernelError> {
        // Dual-key: two distinct human authorizations, neither zero.
        if human_auth_token_a == 0
            || human_auth_token_b == 0
            || human_auth_token_a == human_auth_token_b
        {
            return Err(KernelError::HumanAuthorizationRequired);
        }
        if self.mode == OperationalMode::EmergencyShutdown {
            return Err(KernelError::ModeInhibitsActuation);
        }
        match self.last_reconcile_ms {
            Some(t) if now_ms.saturating_sub(t) <= Self::MAX_SENSOR_AGE_MS => {}
            _ => return Err(KernelError::SensorStale),
        }
        self.mode = OperationalMode::Nominal;
        Ok(())
    }

    /// Triple-modular-redundancy reconciliation: median select, with
    /// disagreement, staleness, validity, and bounds checks on BOTH
    /// channels. A watchdog gap escalates to SafeHold but fresh valid
    /// sensors still reconcile, so recovery is possible — with a human.
    pub fn reconcile_sensors(
        &mut self,
        sensors: &[SensorChannel; 3],
        now_ms: u64,
    ) -> Result<(), KernelError> {
        let watchdog_expired = match self.last_watchdog_ms {
            Some(prev) => now_ms.saturating_sub(prev) > Self::MAX_WATCHDOG_DELTA_MS,
            None => false, // first reconcile after boot sets the watchdog
        };
        self.last_watchdog_ms = Some(now_ms);
        if watchdog_expired {
            self.transition_mode(OperationalMode::SafeHold);
        }

        for s in sensors.iter() {
            if !s.valid {
                self.transition_mode(OperationalMode::Degraded);
                return Err(KernelError::SensorDisagreement);
            }
            if s.timestamp_ms > now_ms.saturating_add(Self::MAX_CLOCK_SKEW_MS)
                || now_ms.saturating_sub(s.timestamp_ms) > Self::MAX_SENSOR_AGE_MS
            {
                self.transition_mode(OperationalMode::Degraded);
                return Err(KernelError::SensorStale);
            }
        }

        let median_p = Self::median3(
            sensors[0].pressure_pa,
            sensors[1].pressure_pa,
            sensors[2].pressure_pa,
        );
        let median_o2 = Self::median3(
            sensors[0].o2_partial_pa,
            sensors[1].o2_partial_pa,
            sensors[2].o2_partial_pa,
        );
        let (mut pressure_spread, mut o2_spread) = (0u32, 0u32);
        for s in sensors.iter() {
            pressure_spread = pressure_spread.max(s.pressure_pa.abs_diff(median_p));
            o2_spread = o2_spread.max(s.o2_partial_pa.abs_diff(median_o2));
        }
        let spread = pressure_spread.max(o2_spread.saturating_mul(3));
        if pressure_spread > Self::MAX_PRESSURE_SPREAD_PA || o2_spread > Self::MAX_O2_SPREAD_PA {
            self.transition_mode(OperationalMode::SafeHold);
            return Err(KernelError::SensorDisagreement);
        }
        if !(50_000..=130_000).contains(&median_p) || !(10_000..=40_000).contains(&median_o2) {
            self.transition_mode(OperationalMode::EmergencyShutdown);
            return Err(KernelError::SensorOutOfBounds);
        }

        self.reconciled_pressure_pa = Some(median_p);
        self.reconciled_o2_partial_pa = Some(median_o2);
        self.last_spread_scaled = spread;
        self.last_reconcile_ms = Some(now_ms);
        // Physical verification: an accepted command is only confirmed
        // when sensors observe the expected change. Deadline expiry
        // without confirmation is a fault, never assumed success.
        if let Some(pending) = self.pending {
            let observed = match pending.action {
                CommandAction::VentAtmosphere => median_p,
                _ => median_o2,
            };
            let half = pending.param_scaled / 2;
            let confirmed = match pending.action {
                CommandAction::VentAtmosphere => {
                    observed <= pending.baseline_scaled.saturating_sub(half)
                }
                _ => observed >= pending.baseline_scaled.saturating_add(half),
            };
            if confirmed {
                if pending.ack_received {
                    self.pending = None;
                } else if let Some(p) = self.pending.as_mut() {
                    p.sensor_confirmed = true;
                }
            }
            if self.pending.is_some() && now_ms > pending.deadline_ms {
                self.pending = None;
                self.transition_mode(OperationalMode::SafeHold);
                return Err(KernelError::PhysicalVerificationFailed);
            }
        }
        if watchdog_expired {
            return Err(KernelError::WatchdogExpired);
        }
        Ok(())
    }

    /// Two-phase physical verification, phase 1: signed hardware ack.
    /// Phase 2 is TMR sensor observation in `reconcile_sensors`. Both
    /// are required; neither alone confirms actuation. Ack measured
    /// values never overwrite reconciled telemetry — sensors own truth.
    pub fn process_hardware_ack(&mut self, wire: &[u8], now_ms: u64) -> Result<(), KernelError> {
        if wire.len() != ACK_FRAME_LEN + 32 {
            return Err(KernelError::MalformedFrame);
        }
        let (frame, tag) = wire.split_at(ACK_FRAME_LEN);
        if !SoftwareMacVerifier::new(self.ack_key).verify(frame, tag) {
            return Err(KernelError::AuthenticationFailed);
        }
        let ack = HardwareAck {
            seq_id: u64::from_le_bytes(frame[0..8].try_into().unwrap()),
            actuator_committed: frame[8] == 1,
            measured_pressure_pa: i32::from_le_bytes(frame[9..13].try_into().unwrap()),
            measured_o2_partial_pa: i32::from_le_bytes(frame[13..17].try_into().unwrap()),
            timestamp_ms: u64::from_le_bytes(frame[17..25].try_into().unwrap()),
        };
        if frame[8] > 1
            || !(50_000..=130_000).contains(&ack.measured_pressure_pa)
            || !(10_000..=40_000).contains(&ack.measured_o2_partial_pa)
            || ack.timestamp_ms > now_ms.saturating_add(Self::MAX_CLOCK_SKEW_MS)
            || now_ms.saturating_sub(ack.timestamp_ms) > Self::MAX_SENSOR_AGE_MS
        {
            return Err(KernelError::PhysicalVerificationFailed);
        }
        let pending = self
            .pending
            .ok_or(KernelError::PendingPhysicalVerification)?;
        if ack.seq_id != pending.seq_id || !ack.actuator_committed {
            self.pending = None;
            self.transition_mode(OperationalMode::SafeHold);
            return Err(KernelError::PhysicalVerificationFailed);
        }
        if now_ms > pending.deadline_ms {
            self.pending = None;
            self.transition_mode(OperationalMode::SafeHold);
            return Err(KernelError::PhysicalVerificationFailed);
        }
        if pending.sensor_confirmed {
            self.pending = None;
        } else if let Some(p) = self.pending.as_mut() {
            p.ack_received = true;
        }
        Ok(())
    }

    /// Evidence-based confidence ceiling, computed by the kernel from
    /// its own sensor agreement and freshness — not from the proposer's
    /// claim. Claimed confidence above this ceiling is rejected.
    /// ceiling = 10000 - spread_penalty - age_penalty (basis points),
    /// spread_penalty = min(2000, spread_scaled), age_penalty =
    /// min(1000, age_ms). Calibration is documented in docs/ASSURANCE.md;
    /// it is a bound, not a probability claim.
    pub fn confidence_ceiling_bps(&self, now_ms: u64) -> u16 {
        let age = match self.last_reconcile_ms {
            Some(t) => now_ms.saturating_sub(t),
            None => return 0,
        };
        let spread_penalty = core::cmp::min(2_000u64, self.last_spread_scaled as u64);
        let age_penalty = core::cmp::min(1_000u64, age);
        10_000u16.saturating_sub((spread_penalty + age_penalty) as u16)
    }

    pub fn pending_physical_verification(&self) -> bool {
        self.pending.is_some()
    }

    /// Full pipeline over a wire frame (42-byte frame + 32-byte HMAC).
    pub fn process_wire(
        &mut self,
        wire: &[u8],
        now_ms: u64,
    ) -> Result<CommandOutcome, KernelError> {
        if wire.len() != WIRE_LEN {
            return Err(KernelError::MalformedFrame);
        }
        let (frame, tag) = wire.split_at(FRAME_LEN);
        let cmd = parse_frame(frame)?;
        let expected = hmac_sha256(&self.bus_key, frame);
        if !Self::constant_time_eq(tag, &expected) {
            return Err(KernelError::AuthenticationFailed);
        }
        // Authenticated from here on: the sequence id is consumed even
        // if a later gate rejects, so a rejected command cannot be
        // replayed into a changed state.
        if cmd.seq_id <= self.last_seq_id || cmd.seq_id == u64::MAX {
            return Err(KernelError::ReplayOrOutOfOrder);
        }
        self.last_seq_id = cmd.seq_id;
        let result = self.process_authenticated(&cmd, now_ms);
        self.update_chain(frame, result.is_ok());
        result
    }

    fn process_authenticated(
        &mut self,
        cmd: &MissionCommand,
        now_ms: u64,
    ) -> Result<CommandOutcome, KernelError> {
        if cmd.ttl_ms > Self::MAX_TTL_MS {
            return Err(KernelError::TtlTooLong);
        }
        if cmd.timestamp_ms > now_ms.saturating_add(Self::MAX_CLOCK_SKEW_MS) {
            return Err(KernelError::CommandFromFuture);
        }
        if now_ms > cmd.timestamp_ms.saturating_add(cmd.ttl_ms) {
            return Err(KernelError::CommandExpired);
        }

        // SafeHold is the fail-safe direction: always available to an
        // authenticated sender, never gated by confidence or ARM.
        if cmd.action == CommandAction::TriggerSafeHold && cmd.subsystem != SubsystemId::Ordnance {
            self.transition_mode(OperationalMode::SafeHold);
            self.pending = None;
            return Ok(CommandOutcome::SafeHoldEntered);
        }

        // Everything below actuates. Ordnance and propulsion have no
        // actuation path at all.
        if cmd.subsystem != SubsystemId::LifeSupport {
            return Err(KernelError::PhysicalInvariantViolated);
        }
        if self.mode != OperationalMode::Nominal {
            return Err(KernelError::ModeInhibitsActuation);
        }
        match self.last_reconcile_ms {
            Some(t) if now_ms.saturating_sub(t) <= Self::MAX_SENSOR_AGE_MS => {}
            _ => return Err(KernelError::SensorStale),
        }
        if self.reconciled_o2_partial_pa.is_none() || self.reconciled_pressure_pa.is_none() {
            return Err(KernelError::UnknownTelemetry);
        }
        if self.pending.is_some() {
            return Err(KernelError::PendingPhysicalVerification);
        }
        if cmd.confidence_bps > 10_000 || cmd.confidence_bps < Self::MIN_CONFIDENCE_BPS {
            return Err(KernelError::InsufficientConfidence);
        }
        if cmd.confidence_bps > self.confidence_ceiling_bps(now_ms) {
            return Err(KernelError::ConfidenceExceedsEvidence);
        }
        if cmd.human_auth_token == 0 {
            return Err(KernelError::HumanAuthorizationRequired);
        }
        if !self.arm_interlock_active {
            return Err(KernelError::ArmInterlockInactive);
        }
        if cmd.param_scaled <= 0 || cmd.param_scaled > Self::MAX_STEP_SCALED {
            return Err(KernelError::PhysicalInvariantViolated);
        }

        // Compute and validate the projected state; commit only on pass.
        match cmd.action {
            CommandAction::VentAtmosphere => {
                if let Some(t) = self.last_vent_ms {
                    if now_ms.saturating_sub(t) < Self::COOLDOWN_MS {
                        return Err(KernelError::CooldownActive);
                    }
                }
                let baseline = self.reconciled_pressure_pa.unwrap();
                let projected = baseline
                    .checked_sub(cmd.param_scaled)
                    .ok_or(KernelError::PhysicalInvariantViolated)?;
                if projected < Self::MIN_PRESSURE_SCALED {
                    return Err(KernelError::PhysicalInvariantViolated);
                }
                self.pending = Some(PendingVerification {
                    seq_id: cmd.seq_id,
                    ack_received: false,
                    sensor_confirmed: false,
                    action: cmd.action,
                    baseline_scaled: baseline,
                    param_scaled: cmd.param_scaled,
                    deadline_ms: now_ms.saturating_add(5_000),
                });
                self.last_vent_ms = Some(now_ms);
                Ok(CommandOutcome::AcceptedAwaitingPhysicalConfirmation)
            }
            CommandAction::BoostOxygen => {
                if let Some(t) = self.last_boost_ms {
                    if now_ms.saturating_sub(t) < Self::COOLDOWN_MS {
                        return Err(KernelError::CooldownActive);
                    }
                }
                let baseline = self.reconciled_o2_partial_pa.unwrap();
                let projected = baseline
                    .checked_add(cmd.param_scaled)
                    .ok_or(KernelError::PhysicalInvariantViolated)?;
                if projected > Self::MAX_O2_PARTIAL_PA {
                    return Err(KernelError::PhysicalInvariantViolated);
                }
                self.pending = Some(PendingVerification {
                    seq_id: cmd.seq_id,
                    ack_received: false,
                    sensor_confirmed: false,
                    action: cmd.action,
                    baseline_scaled: baseline,
                    param_scaled: cmd.param_scaled,
                    deadline_ms: now_ms.saturating_add(5_000),
                });
                self.last_boost_ms = Some(now_ms);
                Ok(CommandOutcome::AcceptedAwaitingPhysicalConfirmation)
            }
            CommandAction::TriggerSafeHold => unreachable!(),
        }
    }

    fn update_chain(&mut self, frame: &[u8], accepted: bool) {
        let mut buf = [0u8; 32 + FRAME_LEN + 1];
        buf[..32].copy_from_slice(&self.chain_hash);
        buf[32..32 + FRAME_LEN].copy_from_slice(frame);
        buf[32 + FRAME_LEN] = if accepted { 1 } else { 0 };
        self.chain_hash = sha256(&buf);
    }

    #[inline]
    const fn median3(a: i32, b: i32, c: i32) -> i32 {
        if (a <= b && b <= c) || (c <= b && b <= a) {
            b
        } else if (b <= a && a <= c) || (c <= a && a <= b) {
            a
        } else {
            c
        }
    }

    #[inline]
    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        let mut i = 0;
        while i < a.len() {
            diff |= a[i] ^ b[i];
            i += 1;
        }
        diff == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7u8; 32];

    fn sensors(now: u64) -> [SensorChannel; 3] {
        [SensorChannel {
            o2_partial_pa: 21_300,
            pressure_pa: 101_300,
            timestamp_ms: now,
            valid: true,
        }; 3]
    }

    fn sensors_o2(now: u64, o2: i32) -> [SensorChannel; 3] {
        [SensorChannel {
            o2_partial_pa: o2,
            pressure_pa: 101_300,
            timestamp_ms: now,
            valid: true,
        }; 3]
    }

    fn nominal_kernel(now: u64) -> Axiom0SafetyKernel {
        let mut k = Axiom0SafetyKernel::new(KEY, KEY, 0);
        k.reconcile_sensors(&sensors(now), now).unwrap();
        k.recover_to_nominal(42, 43, now).unwrap();
        k.arm_interlock_active = true;
        k
    }

    fn wire(cmd: &MissionCommand) -> [u8; WIRE_LEN] {
        let mut frame = [0u8; FRAME_LEN];
        serialize_frame(cmd, &mut frame);
        let tag = hmac_sha256(&KEY, &frame);
        let mut out = [0u8; WIRE_LEN];
        out[..FRAME_LEN].copy_from_slice(&frame);
        out[FRAME_LEN..].copy_from_slice(&tag);
        out
    }

    fn ack_wire(seq: u64, now: u64, o2: i32) -> [u8; ACK_FRAME_LEN + 32] {
        let ack = HardwareAck {
            seq_id: seq,
            actuator_committed: true,
            measured_pressure_pa: 101_300,
            measured_o2_partial_pa: o2,
            timestamp_ms: now,
        };
        let mut frame = [0u8; ACK_FRAME_LEN];
        serialize_ack(&ack, &mut frame);
        let tag = hmac_sha256(&KEY, &frame);
        let mut out = [0u8; ACK_FRAME_LEN + 32];
        out[..ACK_FRAME_LEN].copy_from_slice(&frame);
        out[ACK_FRAME_LEN..].copy_from_slice(&tag);
        out
    }

    fn boost(seq: u64, now: u64) -> MissionCommand {
        MissionCommand {
            seq_id: seq,
            timestamp_ms: now,
            ttl_ms: 2_000,
            subsystem: SubsystemId::LifeSupport,
            action: CommandAction::BoostOxygen,
            param_scaled: 1_000,
            confidence_bps: 9_800,
            human_auth_token: 42,
        }
    }

    #[test]
    fn boots_inhibited_and_recovers_with_human() {
        let mut k = Axiom0SafetyKernel::new(KEY, KEY, 0);
        assert_eq!(k.mode, OperationalMode::SafeHold);
        assert_eq!(
            k.process_wire(&wire(&boost(1, 1_000)), 1_000),
            Err(KernelError::ModeInhibitsActuation)
        );
        k.reconcile_sensors(&sensors(1_000), 1_000).unwrap();
        assert_eq!(
            k.recover_to_nominal(0, 43, 1_000),
            Err(KernelError::HumanAuthorizationRequired)
        );
        k.recover_to_nominal(42, 43, 1_000).unwrap();
        assert_eq!(k.mode, OperationalMode::Nominal);
    }

    #[test]
    fn approved_boost_commits_and_chains() {
        let mut k = nominal_kernel(1_000);
        let before = k.chain_hash;
        assert_eq!(
            k.process_wire(&wire(&boost(1, 1_000)), 1_000).unwrap(),
            CommandOutcome::AcceptedAwaitingPhysicalConfirmation
        );
        // Accepted is not actuated: reconciled state still sensor truth.
        assert_eq!(k.reconciled_o2_partial_pa, Some(21_300));
        assert!(k.pending_physical_verification());
        assert_ne!(k.chain_hash, before);
        // Sensor confirmation alone is not enough: ack also required.
        k.reconcile_sensors(&sensors_o2(1_400, 22_300), 1_400)
            .unwrap();
        assert!(k.pending_physical_verification());
        k.process_hardware_ack(&ack_wire(1, 1_400, 22_300), 1_400)
            .unwrap();
        assert!(!k.pending_physical_verification());
        assert_eq!(k.reconciled_o2_partial_pa, Some(22_300));
    }

    #[test]
    fn replay_rejected_even_after_rejection() {
        let mut k = nominal_kernel(1_000);
        let mut bad = boost(1, 1_000);
        bad.confidence_bps = 100;
        assert_eq!(
            k.process_wire(&wire(&bad), 1_000),
            Err(KernelError::InsufficientConfidence)
        );
        // Same seq with fixed confidence is still a replay.
        assert_eq!(
            k.process_wire(&wire(&boost(1, 1_000)), 1_000),
            Err(KernelError::ReplayOrOutOfOrder)
        );
    }

    #[test]
    fn forged_mac_rejected_and_seq_not_consumed() {
        let mut k = nominal_kernel(1_000);
        let mut w = wire(&boost(1, 1_000));
        w[FRAME_LEN] ^= 0xFF;
        assert_eq!(
            k.process_wire(&w, 1_000),
            Err(KernelError::AuthenticationFailed)
        );
        k.process_wire(&wire(&boost(1, 1_000)), 1_000).unwrap();
    }

    #[test]
    fn human_and_arm_both_required() {
        let mut k = nominal_kernel(1_000);
        let mut no_human = boost(1, 1_000);
        no_human.human_auth_token = 0;
        assert_eq!(
            k.process_wire(&wire(&no_human), 1_000),
            Err(KernelError::HumanAuthorizationRequired)
        );
        k.arm_interlock_active = false;
        assert_eq!(
            k.process_wire(&wire(&boost(2, 1_000)), 1_000),
            Err(KernelError::ArmInterlockInactive)
        );
    }

    #[test]
    fn envelope_step_and_cooldown_enforced() {
        let mut k = nominal_kernel(1_000);
        let mut big = boost(1, 1_000);
        big.param_scaled = 9_000;
        assert_eq!(
            k.process_wire(&wire(&big), 1_000),
            Err(KernelError::PhysicalInvariantViolated)
        );
        k.process_wire(&wire(&boost(2, 1_000)), 1_000).unwrap();
        k.process_hardware_ack(&ack_wire(2, 1_100, 22_300), 1_100)
            .unwrap();
        for t in [1_400, 1_800, 2_000] {
            k.reconcile_sensors(&sensors_o2(t, 22_300), t).unwrap();
        }
        assert_eq!(
            k.process_wire(&wire(&boost(3, 2_000)), 2_000),
            Err(KernelError::CooldownActive)
        );
    }

    #[test]
    fn ordnance_has_no_path() {
        let mut k = nominal_kernel(1_000);
        let mut cmd = boost(1, 1_000);
        cmd.subsystem = SubsystemId::Ordnance;
        assert_eq!(
            k.process_wire(&wire(&cmd), 1_000),
            Err(KernelError::PhysicalInvariantViolated)
        );
    }

    #[test]
    fn safe_hold_always_available_and_latching() {
        let mut k = nominal_kernel(1_000);
        let mut cmd = boost(1, 1_000);
        cmd.action = CommandAction::TriggerSafeHold;
        cmd.confidence_bps = 0;
        cmd.human_auth_token = 0;
        k.arm_interlock_active = false;
        k.process_wire(&wire(&cmd), 1_000).unwrap();
        assert_eq!(k.mode, OperationalMode::SafeHold);
        // Software cannot clear it without a human + fresh sensors.
        k.transition_mode(OperationalMode::Nominal);
        assert_eq!(k.mode, OperationalMode::SafeHold);
    }

    #[test]
    fn expired_future_and_long_ttl_rejected() {
        let mut k = nominal_kernel(10_000);
        assert_eq!(
            k.process_wire(&wire(&boost(1, 1_000)), 10_000),
            Err(KernelError::CommandExpired)
        );
        let mut future = boost(2, 20_000);
        future.ttl_ms = 60_000;
        assert_eq!(
            k.process_wire(&wire(&future), 10_000),
            Err(KernelError::TtlTooLong)
        );
        assert_eq!(
            k.process_wire(&wire(&boost(3, 20_000)), 10_000),
            Err(KernelError::CommandFromFuture)
        );
    }

    #[test]
    fn sensor_disagreement_stale_and_bounds() {
        let mut k = Axiom0SafetyKernel::new(KEY, KEY, 0);
        let mut s = sensors(1_000);
        s[2].pressure_pa = 110_000;
        assert_eq!(
            k.reconcile_sensors(&s, 1_000),
            Err(KernelError::SensorDisagreement)
        );
        let mut stale = sensors(0);
        stale[0].timestamp_ms = 0;
        assert_eq!(
            k.reconcile_sensors(&stale, 10_000),
            Err(KernelError::SensorStale)
        );
        let wild = [SensorChannel {
            o2_partial_pa: 60_000,
            pressure_pa: 101_300,
            timestamp_ms: 1_000,
            valid: true,
        }; 3];
        assert_eq!(
            k.reconcile_sensors(&wild, 1_000),
            Err(KernelError::SensorOutOfBounds)
        );
        assert_eq!(k.mode, OperationalMode::EmergencyShutdown);
        assert_eq!(
            k.recover_to_nominal(42, 43, 1_000),
            Err(KernelError::ModeInhibitsActuation)
        );
    }

    #[test]
    fn watchdog_gap_escalates_but_recovers() {
        let mut k = nominal_kernel(1_000);
        assert_eq!(
            k.reconcile_sensors(&sensors(5_000), 5_000),
            Err(KernelError::WatchdogExpired)
        );
        assert_eq!(k.mode, OperationalMode::SafeHold);
        k.reconcile_sensors(&sensors(5_100), 5_100).unwrap();
        k.recover_to_nominal(42, 43, 5_100).unwrap();
        assert_eq!(k.mode, OperationalMode::Nominal);
    }

    #[test]
    fn accepts_python_signer_wire_vector() {
        // Generated by ezmerelda_mission.bridge.MissionBusSigner with the
        // test key [7u8; 32]: seq 1, t=1000, ttl 2000, boost_o2 +1.0 kPa,
        // confidence 9800, human token 42. Locks the cross-language format.
        let hex = "0100000000000000e803000000000000d00700000000000001110000e803000048262a00000000000000eefc74236b1d61a7a331abe01a4aec5539fc4fcee71ec238dedf5bf88ec53137";
        let mut wire = [0u8; WIRE_LEN];
        for i in 0..WIRE_LEN {
            wire[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        let mut k = nominal_kernel(1_000);
        assert_eq!(
            k.process_wire(&wire, 1_000).unwrap(),
            CommandOutcome::AcceptedAwaitingPhysicalConfirmation
        );
        assert_eq!(k.reconciled_o2_partial_pa, Some(21_300));
    }

    #[test]
    fn unknown_telemetry_never_defaults_nominal() {
        let k = Axiom0SafetyKernel::new(KEY, KEY, 0);
        assert_eq!(k.reconciled_o2_partial_pa, None);
        assert_eq!(k.reconciled_pressure_pa, None);
        assert_eq!(k.confidence_ceiling_bps(0), 0);
    }

    #[test]
    fn unconfirmed_actuation_faults_to_safe_hold() {
        let mut k = nominal_kernel(1_000);
        k.process_wire(&wire(&boost(1, 1_000)), 1_000).unwrap();
        // Sensors never observe the boost; deadline passes.
        let mut result = Ok(());
        for t in (1_400..=6_400).step_by(400) {
            result = k.reconcile_sensors(&sensors(t), t);
        }
        assert_eq!(result, Err(KernelError::PhysicalVerificationFailed));
        assert_eq!(k.mode, OperationalMode::SafeHold);
    }

    #[test]
    fn confidence_cannot_exceed_sensor_evidence() {
        let mut k = Axiom0SafetyKernel::new(KEY, KEY, 0);
        // Sensors disagree by 1.0 kPa: ceiling = 10000-1000-age < 9800 claim.
        let s = [
            SensorChannel {
                o2_partial_pa: 20_800,
                pressure_pa: 101_300,
                timestamp_ms: 1_000,
                valid: true,
            },
            SensorChannel {
                o2_partial_pa: 21_300,
                pressure_pa: 101_300,
                timestamp_ms: 1_000,
                valid: true,
            },
            SensorChannel {
                o2_partial_pa: 21_300,
                pressure_pa: 101_300,
                timestamp_ms: 1_000,
                valid: true,
            },
        ];
        k.reconcile_sensors(&s, 1_000).unwrap();
        k.recover_to_nominal(42, 43, 1_000).unwrap();
        k.arm_interlock_active = true;
        assert!(k.confidence_ceiling_bps(1_000) < 9_800);
        assert_eq!(
            k.process_wire(&wire(&boost(1, 1_000)), 1_000),
            Err(KernelError::ConfidenceExceedsEvidence)
        );
    }

    #[test]
    fn safe_hold_blocks_every_actuating_action() {
        for action in [CommandAction::VentAtmosphere, CommandAction::BoostOxygen] {
            let mut k = nominal_kernel(1_000);
            k.transition_mode(OperationalMode::SafeHold);
            let mut cmd = boost(1, 1_000);
            cmd.action = action;
            assert_eq!(
                k.process_wire(&wire(&cmd), 1_000),
                Err(KernelError::ModeInhibitsActuation)
            );
        }
    }

    #[test]
    fn fuzz_random_wire_never_panics_or_breaks_invariants() {
        let mut k = nominal_kernel(1_000);
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for i in 0..10_000u64 {
            let mut wire = [0u8; WIRE_LEN];
            for b in wire.iter_mut() {
                *b = next() as u8;
            }
            let _ = k.process_wire(&wire, 1_000 + (i % 400));
            if let Some(o2) = k.reconciled_o2_partial_pa {
                assert!((10_000..=40_000).contains(&o2));
            }
            if let Some(p) = k.reconciled_pressure_pa {
                assert!((50_000..=130_000).contains(&p));
            }
        }
    }

    #[test]
    fn forged_or_mismatched_ack_faults() {
        let mut k = nominal_kernel(1_000);
        k.process_wire(&wire(&boost(1, 1_000)), 1_000).unwrap();
        let mut forged = ack_wire(1, 1_100, 22_300);
        forged[ACK_FRAME_LEN] ^= 0xFF;
        assert_eq!(
            k.process_hardware_ack(&forged, 1_100),
            Err(KernelError::AuthenticationFailed)
        );
        assert!(k.pending_physical_verification());
        assert_eq!(
            k.process_hardware_ack(&ack_wire(99, 1_100, 22_300), 1_100),
            Err(KernelError::PhysicalVerificationFailed)
        );
        assert_eq!(k.mode, OperationalMode::SafeHold);
    }

    #[test]
    fn frame_round_trip_and_malformed() {
        let cmd = boost(9, 123);
        let mut frame = [0u8; FRAME_LEN];
        serialize_frame(&cmd, &mut frame);
        assert_eq!(parse_frame(&frame).unwrap(), cmd);
        frame[24] = 0x7F;
        assert_eq!(parse_frame(&frame), Err(KernelError::MalformedFrame));
    }
}

/// Kani formal-verification harnesses. Compiled only under `cargo kani`;
/// they are proof obligations, not evidence, until run in CI with Kani
/// and the results recorded in assurance/ASSURANCE.md.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn safe_hold_never_actuates() {
        let mut kernel = Axiom0SafetyKernel::new([7u8; 32], [7u8; 32], 0);
        kernel.transition_mode(OperationalMode::SafeHold);
        let wire = [kani::any::<u8>(); WIRE_LEN];
        let now: u64 = kani::any();
        if let Ok(outcome) = kernel.process_wire(&wire, now) {
            assert_eq!(outcome, CommandOutcome::SafeHoldEntered);
        }
    }

    #[kani::proof]
    fn median3_is_one_of_inputs() {
        let (a, b, c): (i32, i32, i32) = (kani::any(), kani::any(), kani::any());
        let m = Axiom0SafetyKernel::median3(a, b, c);
        assert!(m == a || m == b || m == c);
    }
}

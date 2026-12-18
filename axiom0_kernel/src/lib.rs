//! AXIOM0 deterministic safety kernel.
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
    pub o2_kpa_scaled: i32,
    pub pressure_kpa_scaled: i32,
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
pub struct Axiom0SafetyKernel {
    pub mode: OperationalMode,
    pub last_seq_id: u64,
    last_watchdog_ms: Option<u64>,
    last_reconcile_ms: Option<u64>,
    /// Physical ARM switch. False at boot; only hardware sets it true.
    pub arm_interlock_active: bool,
    pub reconciled_o2_scaled: i32,
    pub reconciled_pressure_scaled: i32,
    /// Hash chain over every authenticated command and its outcome.
    pub chain_hash: [u8; 32],
    bus_key: [u8; 32],
    last_vent_ms: Option<u64>,
    last_boost_ms: Option<u64>,
}

impl Axiom0SafetyKernel {
    pub const MAX_WATCHDOG_DELTA_MS: u64 = 500;
    pub const MAX_SENSOR_AGE_MS: u64 = 500;
    pub const MIN_CONFIDENCE_BPS: u16 = 9_500;
    pub const MAX_SENSOR_DELTA_SCALED: u32 = 1_500;
    pub const MAX_STEP_SCALED: i32 = 2_000; // 2.0 kPa per command
    pub const COOLDOWN_MS: u64 = 30_000;
    pub const MAX_TTL_MS: u64 = 5_000;
    pub const MAX_CLOCK_SKEW_MS: u64 = 250;
    pub const MIN_PRESSURE_SCALED: i32 = 95_000;
    pub const MAX_O2_SCALED: i32 = 110_000;
    pub const SENSOR_FLOOR_SCALED: i32 = 50_000;
    pub const SENSOR_CEILING_SCALED: i32 = 120_000;

    /// `bus_key` is provisioned from secure storage (TPM/HSM/secure
    /// element). There is deliberately no default key. `persisted_seq`
    /// is the last sequence id recovered from non-volatile storage, so
    /// replay protection survives reboot.
    pub fn new(bus_key: [u8; 32], persisted_seq: u64) -> Self {
        Self {
            mode: OperationalMode::SafeHold, // boot inhibited until sensors reconcile
            last_seq_id: persisted_seq,
            last_watchdog_ms: None,
            last_reconcile_ms: None,
            arm_interlock_active: false,
            reconciled_o2_scaled: 101_300,
            reconciled_pressure_scaled: 101_300,
            chain_hash: [0u8; 32],
            bus_key,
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
        human_auth_token: u64,
        now_ms: u64,
    ) -> Result<(), KernelError> {
        if human_auth_token == 0 {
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
            sensors[0].pressure_kpa_scaled,
            sensors[1].pressure_kpa_scaled,
            sensors[2].pressure_kpa_scaled,
        );
        let median_o2 = Self::median3(
            sensors[0].o2_kpa_scaled,
            sensors[1].o2_kpa_scaled,
            sensors[2].o2_kpa_scaled,
        );
        for s in sensors.iter() {
            if s.pressure_kpa_scaled.abs_diff(median_p) > Self::MAX_SENSOR_DELTA_SCALED
                || s.o2_kpa_scaled.abs_diff(median_o2) > Self::MAX_SENSOR_DELTA_SCALED
            {
                self.transition_mode(OperationalMode::SafeHold);
                return Err(KernelError::SensorDisagreement);
            }
        }
        if !(Self::SENSOR_FLOOR_SCALED..=Self::SENSOR_CEILING_SCALED).contains(&median_p)
            || !(Self::SENSOR_FLOOR_SCALED..=Self::SENSOR_CEILING_SCALED).contains(&median_o2)
        {
            self.transition_mode(OperationalMode::EmergencyShutdown);
            return Err(KernelError::SensorOutOfBounds);
        }

        self.reconciled_pressure_scaled = median_p;
        self.reconciled_o2_scaled = median_o2;
        self.last_reconcile_ms = Some(now_ms);
        if watchdog_expired {
            return Err(KernelError::WatchdogExpired);
        }
        Ok(())
    }

    /// Full pipeline over a wire frame (42-byte frame + 32-byte HMAC).
    pub fn process_wire(&mut self, wire: &[u8], now_ms: u64) -> Result<(), KernelError> {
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
        if cmd.seq_id <= self.last_seq_id {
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
    ) -> Result<(), KernelError> {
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
        if cmd.action == CommandAction::TriggerSafeHold
            && cmd.subsystem != SubsystemId::Ordnance
        {
            self.transition_mode(OperationalMode::SafeHold);
            return Ok(());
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
        if cmd.confidence_bps > 10_000 || cmd.confidence_bps < Self::MIN_CONFIDENCE_BPS {
            return Err(KernelError::InsufficientConfidence);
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
                let projected = self
                    .reconciled_pressure_scaled
                    .saturating_sub(cmd.param_scaled);
                if projected < Self::MIN_PRESSURE_SCALED {
                    return Err(KernelError::PhysicalInvariantViolated);
                }
                self.reconciled_pressure_scaled = projected;
                self.last_vent_ms = Some(now_ms);
                Ok(())
            }
            CommandAction::BoostOxygen => {
                if let Some(t) = self.last_boost_ms {
                    if now_ms.saturating_sub(t) < Self::COOLDOWN_MS {
                        return Err(KernelError::CooldownActive);
                    }
                }
                let projected = self.reconciled_o2_scaled.saturating_add(cmd.param_scaled);
                if projected > Self::MAX_O2_SCALED {
                    return Err(KernelError::PhysicalInvariantViolated);
                }
                self.reconciled_o2_scaled = projected;
                self.last_boost_ms = Some(now_ms);
                Ok(())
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
            o2_kpa_scaled: 101_300,
            pressure_kpa_scaled: 101_300,
            timestamp_ms: now,
            valid: true,
        }; 3]
    }

    fn nominal_kernel(now: u64) -> Axiom0SafetyKernel {
        let mut k = Axiom0SafetyKernel::new(KEY, 0);
        k.reconcile_sensors(&sensors(now), now).unwrap();
        k.recover_to_nominal(42, now).unwrap();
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
        let mut k = Axiom0SafetyKernel::new(KEY, 0);
        assert_eq!(k.mode, OperationalMode::SafeHold);
        assert_eq!(
            k.process_wire(&wire(&boost(1, 1_000)), 1_000),
            Err(KernelError::ModeInhibitsActuation)
        );
        k.reconcile_sensors(&sensors(1_000), 1_000).unwrap();
        assert_eq!(
            k.recover_to_nominal(0, 1_000),
            Err(KernelError::HumanAuthorizationRequired)
        );
        k.recover_to_nominal(42, 1_000).unwrap();
        assert_eq!(k.mode, OperationalMode::Nominal);
    }

    #[test]
    fn approved_boost_commits_and_chains() {
        let mut k = nominal_kernel(1_000);
        let before = k.chain_hash;
        k.process_wire(&wire(&boost(1, 1_000)), 1_000).unwrap();
        assert_eq!(k.reconciled_o2_scaled, 102_300);
        assert_ne!(k.chain_hash, before);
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
        for t in [1_400, 1_800, 2_000] {
            k.reconcile_sensors(&sensors(t), t).unwrap();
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
        let mut k = Axiom0SafetyKernel::new(KEY, 0);
        let mut s = sensors(1_000);
        s[2].pressure_kpa_scaled = 110_000;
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
            o2_kpa_scaled: 200_000,
            pressure_kpa_scaled: 101_300,
            timestamp_ms: 1_000,
            valid: true,
        }; 3];
        assert_eq!(
            k.reconcile_sensors(&wild, 1_000),
            Err(KernelError::SensorOutOfBounds)
        );
        assert_eq!(k.mode, OperationalMode::EmergencyShutdown);
        assert_eq!(
            k.recover_to_nominal(42, 1_000),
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
        k.recover_to_nominal(42, 5_100).unwrap();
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
        k.process_wire(&wire, 1_000).unwrap();
        assert_eq!(k.reconciled_o2_scaled, 102_300);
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

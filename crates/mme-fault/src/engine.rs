//! Thread-safe 4-layer fault & anomaly injection engine (`FaultEngine`).

use std::cmp::Reverse;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use dashmap::DashMap;
use mme_s1ap::{Criticality, ProtocolIeField, ProtocolIeId, S1apIe, S1apPdu};
use serde::{Deserialize, Serialize};
use tracing::{debug, trace, warn};

use crate::error::FaultError;
use crate::rule::{
    decode_hex_bytes, normalize_pdu_choice, pdu_choice_str, FaultAction, FaultMatcher, FaultRule,
    FaultRuleStatus, HookPoint,
};

/// Fast-path bit indicating at least one enabled rule carries `AuthBadMac` or `NasBadMac`.
const CRYPTO_FLAG_BIT: u8 = 1 << 5;

/// Returns `true` when `rule` contains at least one action and every action is a crypto
/// MAC corruption flag (`AuthBadMac` / `NasBadMac`).
///
/// Crypto-only rules are counted once in [`FaultEngine::check_crypto_flags`] and skipped in
/// [`FaultEngine::evaluate_typed_s1ap`] / [`FaultEngine::evaluate_raw_bytes`]. Mixed rules
/// (combining crypto flags with signaling/transport actions) are peeked without incrementing
/// counters in `check_crypto_flags`, leaving the single authoritative increment to the
/// subsequent signaling evaluation pass.
#[inline]
fn is_crypto_only_rule(rule: &FaultRule) -> bool {
    !rule.actions.is_empty() && rule.actions.iter().all(FaultAction::is_crypto_flag)
}

/// Metadata about the current signaling/transport event passed to [`FaultEngine`] evaluators.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultContext {
    /// eNB identifier (e.g. `"0x00102"`).
    pub enb_id: Option<String>,
    /// Subscriber IMSI (e.g. `"001010000000001"`).
    pub imsi: Option<String>,
    /// S1AP numeric `ProcedureCode` (`0..=255`).
    pub s1ap_procedure_code: Option<u8>,
    /// S1AP top-level CHOICE (`"initiating"`, `"successful_outcome"`, `"unsuccessful_outcome"`).
    pub s1ap_pdu_choice: Option<String>,
    /// NAS message type octet (e.g. `0x52` = Authentication Request).
    pub nas_msg_type: Option<u8>,
}

impl FaultContext {
    /// Creates an empty [`FaultContext`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`FaultContext`] pre-populated with `s1ap_procedure_code` and `s1ap_pdu_choice`
    /// extracted from an [`S1apPdu`].
    pub fn from_s1ap_pdu(pdu: &S1apPdu) -> Self {
        Self {
            enb_id: None,
            imsi: None,
            s1ap_procedure_code: Some(pdu.procedure_code()),
            s1ap_pdu_choice: Some(pdu_choice_str(pdu.choice()).to_owned()),
            nas_msg_type: None,
        }
    }

    /// Sets `enb_id` on this context.
    pub fn with_enb_id(mut self, enb_id: impl Into<String>) -> Self {
        self.enb_id = Some(enb_id.into());
        self
    }

    /// Sets `imsi` on this context.
    pub fn with_imsi(mut self, imsi: impl Into<String>) -> Self {
        self.imsi = Some(imsi.into());
        self
    }

    /// Sets `s1ap_procedure_code` on this context.
    pub fn with_s1ap_procedure_code(mut self, code: u8) -> Self {
        self.s1ap_procedure_code = Some(code);
        self
    }

    /// Sets `s1ap_pdu_choice` on this context.
    pub fn with_s1ap_pdu_choice(mut self, choice: impl Into<String>) -> Self {
        self.s1ap_pdu_choice = Some(choice.into());
        self
    }

    /// Sets `nas_msg_type` on this context.
    pub fn with_nas_msg_type(mut self, msg_type: u8) -> Self {
        self.nas_msg_type = Some(msg_type);
        self
    }
}

/// Borrowed view used during zero-allocation rule matching.
struct EffectiveContext<'a> {
    enb_id: Option<&'a str>,
    imsi: Option<&'a str>,
    s1ap_procedure_code: Option<u8>,
    s1ap_pdu_choice: Option<&'a str>,
    nas_msg_type: Option<u8>,
}

impl<'a> EffectiveContext<'a> {
    fn from_ctx(ctx: &'a FaultContext) -> Self {
        Self {
            enb_id: ctx.enb_id.as_deref(),
            imsi: ctx.imsi.as_deref(),
            s1ap_procedure_code: ctx.s1ap_procedure_code,
            s1ap_pdu_choice: ctx.s1ap_pdu_choice.as_deref(),
            nas_msg_type: ctx.nas_msg_type,
        }
    }

    fn from_ctx_and_pdu(ctx: &'a FaultContext, pdu: &S1apPdu) -> Self {
        Self {
            enb_id: ctx.enb_id.as_deref(),
            imsi: ctx.imsi.as_deref(),
            s1ap_procedure_code: ctx.s1ap_procedure_code.or(Some(pdu.procedure_code())),
            s1ap_pdu_choice: ctx
                .s1ap_pdu_choice
                .as_deref()
                .or(Some(pdu_choice_str(pdu.choice()))),
            nas_msg_type: ctx.nas_msg_type,
        }
    }
}

fn matcher_matches(matcher: &FaultMatcher, ctx: &EffectiveContext<'_>) -> bool {
    if let Some(expected_enb) = &matcher.enb_id {
        if !ctx
            .enb_id
            .is_some_and(|actual| actual.eq_ignore_ascii_case(expected_enb))
        {
            return false;
        }
    }

    if let Some(expected_imsi) = &matcher.imsi {
        if ctx.imsi != Some(expected_imsi.as_str()) {
            return false;
        }
    }

    if let Some(prefix) = &matcher.imsi_prefix {
        if !ctx
            .imsi
            .is_some_and(|actual| actual.starts_with(prefix.as_str()))
        {
            return false;
        }
    }

    if let Some(expected_proc) = matcher.s1ap_procedure_code {
        if ctx.s1ap_procedure_code != Some(expected_proc) {
            return false;
        }
    }

    if let Some(expected_choice) = &matcher.s1ap_pdu_choice {
        let expected_norm = normalize_pdu_choice(expected_choice);
        let actual_norm = ctx.s1ap_pdu_choice.and_then(normalize_pdu_choice);
        if expected_norm.is_none() || expected_norm != actual_norm {
            return false;
        }
    }

    if let Some(expected_nas) = matcher.nas_msg_type {
        if ctx.nas_msg_type != Some(expected_nas) {
            return false;
        }
    }

    true
}

/// Terminal or pass-through outcome of a fault pipeline evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultOutcome<T> {
    /// Continue forwarding the (possibly mutated) payload.
    Pass(T),
    /// Silently drop the message/frame.
    Drop {
        /// Rule IDs that applied to this event.
        applied_rules: Vec<String>,
    },
    /// Abort the SCTP association immediately.
    AbortSctp {
        /// Optional raw SCTP error cause payload bytes.
        cause: Option<Bytes>,
        /// Rule IDs that applied to this event.
        applied_rules: Vec<String>,
    },
}

impl<T> FaultOutcome<T> {
    /// Returns `true` if the outcome is [`FaultOutcome::Pass`].
    pub fn is_pass(&self) -> bool {
        matches!(self, Self::Pass(_))
    }

    /// Returns `true` if the outcome is [`FaultOutcome::Drop`].
    pub fn is_drop(&self) -> bool {
        matches!(self, Self::Drop { .. })
    }

    /// Returns `true` if the outcome is [`FaultOutcome::AbortSctp`].
    pub fn is_abort_sctp(&self) -> bool {
        matches!(self, Self::AbortSctp { .. })
    }

    /// Extracts the inner payload if this outcome is [`FaultOutcome::Pass`].
    pub fn into_pass(self) -> Option<T> {
        match self {
            Self::Pass(val) => Some(val),
            _ => None,
        }
    }
}

/// Full result returned by [`FaultEngine::evaluate_typed_s1ap`] and [`FaultEngine::evaluate_raw_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultEvalResult<T> {
    /// Pass/Drop/AbortSctp decision with potentially mutated payload.
    pub outcome: FaultOutcome<T>,
    /// Accumulated artificial delay in milliseconds (`0` when no delay rule matched).
    pub delay_ms: u64,
    /// Ordered list of rule IDs whose actions were applied.
    pub applied_rules: Vec<String>,
    /// `true` if an applied rule requested corrupting EPS AKA `AUTN` `MAC-A`.
    pub auth_bad_mac: bool,
    /// `true` if an applied rule requested corrupting NAS integrity `MAC-I`.
    pub nas_bad_mac: bool,
}

impl<T> FaultEvalResult<T> {
    /// Constructs an untouched pass-through result (zero-allocation fast path).
    #[inline]
    pub fn pass_untouched(value: T) -> Self {
        Self {
            outcome: FaultOutcome::Pass(value),
            delay_ms: 0,
            applied_rules: Vec::new(),
            auth_bad_mac: false,
            nas_bad_mac: false,
        }
    }

    /// Returns the artificial delay as a [`Duration`].
    #[inline]
    pub const fn delay(&self) -> Duration {
        Duration::from_millis(self.delay_ms)
    }

    /// Sleeps asynchronously if `delay_ms > 0`.
    pub async fn sleep_if_delayed(&self) {
        FaultEngine::apply_delay(self.delay_ms).await;
    }
}

/// Evaluation result for typed S1AP PDU hooks (`HookPoint::UlTypedS1ap` / `HookPoint::DlTypedS1ap`).
pub type TypedFaultResult = FaultEvalResult<S1apPdu>;

/// Evaluation result for raw byte / transport hooks (`HookPoint::UlRawS1ap` / `DlRawS1ap` / `Transport`).
pub type RawFaultResult = FaultEvalResult<Bytes>;

/// Crypto-layer MAC corruption flags queried by the MME FSM before constructing AKA/NAS messages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CryptoFaultFlags {
    /// `true` when MME should corrupt `AUTN` `MAC-A` in `AuthenticationRequest`.
    pub auth_bad_mac: bool,
    /// `true` when MME should corrupt downlink NAS Integrity `MAC-I`.
    pub nas_bad_mac: bool,
    /// Rule IDs that triggered these flags.
    pub applied_rules: Vec<String>,
}

impl CryptoFaultFlags {
    /// Returns `true` if any crypto corruption flag is set.
    #[inline]
    pub const fn any(&self) -> bool {
        self.auth_bad_mac || self.nas_bad_mac
    }
}

/// Internal per-rule state stored inside `DashMap`.
struct RuleEntry {
    rule: FaultRule,
    enabled: AtomicBool,
    total_matches: AtomicU64,
    applied_hits: AtomicU64,
}

impl RuleEntry {
    fn new(rule: FaultRule) -> Self {
        let enabled = AtomicBool::new(rule.enabled);
        Self {
            rule,
            enabled,
            total_matches: AtomicU64::new(0),
            applied_hits: AtomicU64::new(0),
        }
    }

    fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    fn status(&self) -> FaultRuleStatus {
        let mut rule = self.rule.clone();
        rule.enabled = self.is_enabled();
        FaultRuleStatus {
            rule,
            total_matches: self.total_matches.load(Ordering::Relaxed),
            applied_hits: self.applied_hits.load(Ordering::Relaxed),
        }
    }
}

/// Lock-free atomic SplitMix64 PRNG for sampling `DelayMs { min, max }` ranges.
struct AtomicRng(AtomicU64);

impl AtomicRng {
    fn new() -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        Self(AtomicU64::new(seed | 1))
    }

    fn next_u64(&self) -> u64 {
        let x = self
            .0
            .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
            .wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range_inclusive(&self, min: u64, max: u64) -> u64 {
        if min >= max {
            return min;
        }
        let span = max - min;
        if span == u64::MAX {
            return self.next_u64();
        }
        min + (self.next_u64() % (span + 1))
    }
}

/// Thread-safe, zero-contention programmable 4-layer fault & anomaly injection engine.
///
/// When no enabled rules are installed (or no enabled rule targets the evaluated [`HookPoint`]),
/// evaluation returns immediately after a single `Acquire` atomic load with zero lock contention
/// and zero heap allocations.
pub struct FaultEngine {
    rules: DashMap<String, Arc<RuleEntry>>,
    has_active_rules: AtomicBool,
    active_hooks: AtomicU8,
    /// Serializes rare CRUD write mutations so `has_active_rules` / `active_hooks` stay strictly
    /// consistent with `rules`. Never acquired on the hot evaluation path.
    write_lock: Mutex<()>,
    rng: AtomicRng,
}

impl std::fmt::Debug for FaultEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaultEngine")
            .field("rule_count", &self.rules.len())
            .field(
                "has_active_rules",
                &self.has_active_rules.load(Ordering::Relaxed),
            )
            .field("active_hooks", &self.active_hooks.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for FaultEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl FaultEngine {
    /// Creates an empty [`FaultEngine`].
    pub fn new() -> Self {
        Self {
            rules: DashMap::new(),
            has_active_rules: AtomicBool::new(false),
            active_hooks: AtomicU8::new(0),
            write_lock: Mutex::new(()),
            rng: AtomicRng::new(),
        }
    }

    /// Returns `true` if no rules are registered at all.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Returns the total number of registered rules (both enabled and disabled).
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` if at least one enabled rule is currently installed.
    #[inline]
    pub fn has_active_rules(&self) -> bool {
        self.has_active_rules.load(Ordering::Acquire)
    }

    /// Validates and inserts (or replaces) a [`FaultRule`] by `rule.id`.
    ///
    /// Replacing an existing rule resets its match/hit counters to zero.
    pub fn upsert_rule(&self, rule: FaultRule) -> Result<(), FaultError> {
        rule.validate()?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let id = rule.id.clone();
        self.rules.insert(id, Arc::new(RuleEntry::new(rule)));
        self.refresh_fast_path_flags();
        Ok(())
    }

    /// Enables or disables an existing rule in-place without resetting its hit counters.
    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<(), FaultError> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let entry = self
            .rules
            .get(id)
            .ok_or_else(|| FaultError::RuleNotFound {
                rule_id: id.to_owned(),
            })?;
        entry.enabled.store(enabled, Ordering::Release);
        drop(entry);
        self.refresh_fast_path_flags();
        Ok(())
    }

    /// Removes a rule by `id`, returning its final [`FaultRuleStatus`] if it existed.
    pub fn remove_rule(&self, id: &str) -> Option<FaultRuleStatus> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let removed = self.rules.remove(id).map(|(_, entry)| entry.status());
        self.refresh_fast_path_flags();
        removed
    }

    /// Removes all rules and resets fast-path flags immediately.
    pub fn clear_all(&self) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.rules.clear();
        self.active_hooks.store(0, Ordering::Release);
        self.has_active_rules.store(false, Ordering::Release);
    }

    /// Returns all registered rules and their counters sorted in execution order
    /// (highest `priority` first; ties broken by `id` ascending).
    pub fn list_rules(&self) -> Vec<FaultRuleStatus> {
        let mut list: Vec<FaultRuleStatus> = self
            .rules
            .iter()
            .map(|entry| entry.value().status())
            .collect();
        list.sort_by(|a, b| {
            Reverse(a.rule.priority)
                .cmp(&Reverse(b.rule.priority))
                .then_with(|| a.rule.id.cmp(&b.rule.id))
        });
        list
    }

    /// Returns a single rule and its live counters by `id`.
    pub fn get_rule(&self, id: &str) -> Option<FaultRuleStatus> {
        self.rules.get(id).map(|entry| entry.value().status())
    }

    /// Sleeps asynchronously for `delay_ms` milliseconds when `delay_ms > 0`.
    pub async fn apply_delay(delay_ms: u64) {
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
    }

    /// Evaluates typed S1AP fault rules (typically [`HookPoint::UlTypedS1ap`] or [`HookPoint::DlTypedS1ap`]).
    ///
    /// Mutates IEs using `mme-s1ap`'s `replace_ie`, `upsert_ie`, `remove_ie`, and `push_ie` helpers,
    /// accumulates `delay_ms`, and reports `Drop`, `AbortSctp`, `AuthBadMac`, and `NasBadMac`.
    pub fn evaluate_typed_s1ap(
        &self,
        hook: HookPoint,
        ctx: &FaultContext,
        mut pdu: S1apPdu,
    ) -> Result<TypedFaultResult, FaultError> {
        if !self.has_active_rules.load(Ordering::Acquire)
            || (self.active_hooks.load(Ordering::Acquire) & hook.bit()) == 0
        {
            return Ok(FaultEvalResult::pass_untouched(pdu));
        }

        let effective = EffectiveContext::from_ctx_and_pdu(ctx, &pdu);
        let candidates = self.collect_enabled_for_hook(hook);

        let mut delay_ms: u64 = 0;
        let mut applied_rules: Vec<String> = Vec::new();
        let mut auth_bad_mac = false;
        let mut nas_bad_mac = false;
        let mut dropped = false;
        let mut abort_cause: Option<Option<Bytes>> = None;

        for entry in candidates {
            let rule = &entry.rule;
            if is_crypto_only_rule(rule) {
                continue;
            }
            if !matcher_matches(&rule.matcher, &effective) {
                continue;
            }

            let hit_num = entry.total_matches.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some(range) = rule.matcher.nth_hit {
                if !range.contains(hit_num) {
                    continue;
                }
            }

            entry.applied_hits.fetch_add(1, Ordering::Relaxed);
            applied_rules.push(rule.id.clone());
            debug!(rule_id = %rule.id, ?hook, hit_num, "applying typed S1AP fault rule");

            for action in &rule.actions {
                match action {
                    FaultAction::Drop => {
                        dropped = true;
                    }
                    FaultAction::DelayMs { min, max } => {
                        let sampled = self.rng.gen_range_inclusive(*min, *max);
                        delay_ms = delay_ms.saturating_add(sampled);
                    }
                    FaultAction::ReplaceS1apCause { cause } => {
                        let crit = pdu
                            .find_ie(ProtocolIeId::Cause)
                            .map(|f| f.criticality)
                            .unwrap_or(Criticality::Ignore);
                        let field =
                            ProtocolIeField::new(ProtocolIeId::Cause, crit, S1apIe::Cause(*cause));
                        if !pdu.replace_ie(field.clone()) {
                            pdu.push_ie(field);
                        }
                    }
                    FaultAction::ReplaceS1apIeRaw {
                        ie_id,
                        criticality,
                        raw_hex,
                    } => {
                        let raw_bytes = decode_hex_bytes(raw_hex, &rule.id, "raw_hex")?;
                        let field = ProtocolIeField::raw(*ie_id, *criticality, raw_bytes);
                        if !pdu.replace_ie(field.clone()) {
                            pdu.push_ie(field);
                        }
                    }
                    FaultAction::RemoveS1apIe { ie_id } => {
                        let _ = pdu.remove_ie(*ie_id);
                    }
                    FaultAction::InjectUnknownIe {
                        ie_id,
                        criticality,
                        raw_hex,
                    } => {
                        let raw_bytes = decode_hex_bytes(raw_hex, &rule.id, "raw_hex")?;
                        pdu.push_ie(ProtocolIeField::raw(*ie_id, *criticality, raw_bytes));
                    }
                    FaultAction::ForceSctpAbort { cause_hex } => {
                        let cause = match cause_hex {
                            Some(h) => Some(decode_hex_bytes(h, &rule.id, "cause_hex")?),
                            None => None,
                        };
                        abort_cause = Some(cause);
                    }
                    FaultAction::AuthBadMac => {
                        auth_bad_mac = true;
                    }
                    FaultAction::NasBadMac => {
                        nas_bad_mac = true;
                    }
                    FaultAction::CorruptBytes { .. } | FaultAction::TruncateBytes { .. } => {
                        trace!(
                            rule_id = %rule.id,
                            ?hook,
                            "ignoring raw-byte action during typed S1AP evaluation"
                        );
                    }
                }
            }

            if abort_cause.is_some() || dropped {
                break;
            }
        }

        let outcome = if let Some(cause) = abort_cause {
            FaultOutcome::AbortSctp {
                cause,
                applied_rules: applied_rules.clone(),
            }
        } else if dropped {
            FaultOutcome::Drop {
                applied_rules: applied_rules.clone(),
            }
        } else {
            FaultOutcome::Pass(pdu)
        };

        Ok(FaultEvalResult {
            outcome,
            delay_ms,
            applied_rules,
            auth_bad_mac,
            nas_bad_mac,
        })
    }

    /// Evaluates raw byte and transport fault rules (`HookPoint::UlRawS1ap`, `DlRawS1ap`, `Transport`).
    ///
    /// Supports `CorruptBytes`, `TruncateBytes`, `Drop`, `DelayMs`, and `ForceSctpAbort`.
    pub fn evaluate_raw_bytes(
        &self,
        hook: HookPoint,
        ctx: &FaultContext,
        bytes: Bytes,
    ) -> Result<RawFaultResult, FaultError> {
        if !self.has_active_rules.load(Ordering::Acquire)
            || (self.active_hooks.load(Ordering::Acquire) & hook.bit()) == 0
        {
            return Ok(FaultEvalResult::pass_untouched(bytes));
        }

        let effective = EffectiveContext::from_ctx(ctx);
        let candidates = self.collect_enabled_for_hook(hook);

        let mut buf: Option<Vec<u8>> = None;
        let mut delay_ms: u64 = 0;
        let mut applied_rules: Vec<String> = Vec::new();
        let mut auth_bad_mac = false;
        let mut nas_bad_mac = false;
        let mut dropped = false;
        let mut abort_cause: Option<Option<Bytes>> = None;

        for entry in candidates {
            let rule = &entry.rule;
            if is_crypto_only_rule(rule) {
                continue;
            }
            if !matcher_matches(&rule.matcher, &effective) {
                continue;
            }

            let hit_num = entry.total_matches.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some(range) = rule.matcher.nth_hit {
                if !range.contains(hit_num) {
                    continue;
                }
            }

            entry.applied_hits.fetch_add(1, Ordering::Relaxed);
            applied_rules.push(rule.id.clone());
            debug!(rule_id = %rule.id, ?hook, hit_num, "applying raw-byte/transport fault rule");

            for action in &rule.actions {
                match action {
                    FaultAction::Drop => {
                        dropped = true;
                    }
                    FaultAction::DelayMs { min, max } => {
                        let sampled = self.rng.gen_range_inclusive(*min, *max);
                        delay_ms = delay_ms.saturating_add(sampled);
                    }
                    FaultAction::CorruptBytes { offset, xor_mask } => {
                        let data = buf.get_or_insert_with(|| bytes.to_vec());
                        if let Some(slot) = data.get_mut(*offset) {
                            *slot ^= *xor_mask;
                        } else {
                            warn!(
                                rule_id = %rule.id,
                                offset = *offset,
                                len = data.len(),
                                "corrupt_bytes offset out of bounds; skipping mutation"
                            );
                        }
                    }
                    FaultAction::TruncateBytes { max_len } => {
                        let data = buf.get_or_insert_with(|| bytes.to_vec());
                        if data.len() > *max_len {
                            data.truncate(*max_len);
                        }
                    }
                    FaultAction::ForceSctpAbort { cause_hex } => {
                        let cause = match cause_hex {
                            Some(h) => Some(decode_hex_bytes(h, &rule.id, "cause_hex")?),
                            None => None,
                        };
                        abort_cause = Some(cause);
                    }
                    FaultAction::AuthBadMac => {
                        auth_bad_mac = true;
                    }
                    FaultAction::NasBadMac => {
                        nas_bad_mac = true;
                    }
                    FaultAction::ReplaceS1apCause { .. }
                    | FaultAction::ReplaceS1apIeRaw { .. }
                    | FaultAction::RemoveS1apIe { .. }
                    | FaultAction::InjectUnknownIe { .. } => {
                        trace!(
                            rule_id = %rule.id,
                            ?hook,
                            "ignoring typed S1AP action during raw-byte evaluation"
                        );
                    }
                }
            }

            if abort_cause.is_some() || dropped {
                break;
            }
        }

        let outcome = if let Some(cause) = abort_cause {
            FaultOutcome::AbortSctp {
                cause,
                applied_rules: applied_rules.clone(),
            }
        } else if dropped {
            FaultOutcome::Drop {
                applied_rules: applied_rules.clone(),
            }
        } else {
            let final_bytes = match buf {
                Some(v) => Bytes::from(v),
                None => bytes,
            };
            FaultOutcome::Pass(final_bytes)
        };

        Ok(FaultEvalResult {
            outcome,
            delay_ms,
            applied_rules,
            auth_bad_mac,
            nas_bad_mac,
        })
    }

    /// Evaluates active rules carrying [`FaultAction::AuthBadMac`] or [`FaultAction::NasBadMac`]
    /// against `ctx`, returning crypto corruption directives for the MME FSM.
    pub fn check_crypto_flags(&self, ctx: &FaultContext) -> CryptoFaultFlags {
        if !self.has_active_rules.load(Ordering::Acquire)
            || (self.active_hooks.load(Ordering::Acquire) & CRYPTO_FLAG_BIT) == 0
        {
            return CryptoFaultFlags::default();
        }

        let effective = EffectiveContext::from_ctx(ctx);
        let mut candidates: Vec<Arc<RuleEntry>> = self
            .rules
            .iter()
            .filter_map(|item| {
                let entry = item.value();
                if entry.is_enabled() && entry.rule.has_crypto_action() {
                    Some(Arc::clone(entry))
                } else {
                    None
                }
            })
            .collect();

        candidates.sort_by(|a, b| {
            Reverse(a.rule.priority)
                .cmp(&Reverse(b.rule.priority))
                .then_with(|| a.rule.id.cmp(&b.rule.id))
        });

        let mut flags = CryptoFaultFlags::default();
        for entry in candidates {
            let rule = &entry.rule;
            if !matcher_matches(&rule.matcher, &effective) {
                continue;
            }

            let crypto_only = is_crypto_only_rule(rule);
            let hit_num = if crypto_only {
                entry.total_matches.fetch_add(1, Ordering::Relaxed) + 1
            } else {
                // Mixed crypto + signaling rule: peek the next 1-based hit count without
                // incrementing counters so evaluate_typed_s1ap / evaluate_raw_bytes performs
                // the single authoritative increment.
                entry.total_matches.load(Ordering::Relaxed) + 1
            };

            if let Some(range) = rule.matcher.nth_hit {
                if !range.contains(hit_num) {
                    continue;
                }
            }

            if crypto_only {
                entry.applied_hits.fetch_add(1, Ordering::Relaxed);
            }
            flags.applied_rules.push(rule.id.clone());
            debug!(
                rule_id = %rule.id,
                hit_num,
                crypto_only,
                "applying crypto fault flags"
            );

            for action in &rule.actions {
                match action {
                    FaultAction::AuthBadMac => flags.auth_bad_mac = true,
                    FaultAction::NasBadMac => flags.nas_bad_mac = true,
                    _ => {}
                }
            }
        }

        flags
    }

    fn collect_enabled_for_hook(&self, hook: HookPoint) -> Vec<Arc<RuleEntry>> {
        let mut candidates: Vec<Arc<RuleEntry>> = self
            .rules
            .iter()
            .filter_map(|item| {
                let entry = item.value();
                if entry.rule.hook_point == hook && entry.is_enabled() {
                    Some(Arc::clone(entry))
                } else {
                    None
                }
            })
            .collect();

        candidates.sort_by(|a, b| {
            Reverse(a.rule.priority)
                .cmp(&Reverse(b.rule.priority))
                .then_with(|| a.rule.id.cmp(&b.rule.id))
        });
        candidates
    }

    /// Recomputes `active_hooks` and `has_active_rules` while `write_lock` is held.
    fn refresh_fast_path_flags(&self) {
        let mut mask: u8 = 0;
        let mut any_enabled = false;
        for item in self.rules.iter() {
            let entry = item.value();
            if entry.is_enabled() {
                any_enabled = true;
                mask |= entry.rule.hook_point.bit();
                if entry.rule.has_crypto_action() {
                    mask |= CRYPTO_FLAG_BIT;
                }
            }
        }
        self.active_hooks.store(mask, Ordering::Release);
        self.has_active_rules.store(any_enabled, Ordering::Release);
    }
}

//! Programmable fault-injection rule DSL (`HookPoint`, `HitRange`, `FaultMatcher`, `FaultAction`,
//! `FaultRule`, and `FaultRuleStatus`).

use bytes::Bytes;
use mme_s1ap::{Cause, Criticality, PduChoice};
use serde::{Deserialize, Serialize};

use crate::error::FaultError;

/// The interceptor layer at which a fault rule is evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookPoint {
    /// Hook 1: Uplink raw S1AP bytes received from SCTP before APER decoding.
    UlRawS1ap,
    /// Hook 2: Uplink decoded `S1apPdu` before MME FSM processing.
    UlTypedS1ap,
    /// Hook 3: Downlink constructed `S1apPdu` after MME FSM processing and before APER encoding.
    DlTypedS1ap,
    /// Hook 4: Downlink encoded APER bytes before SCTP transmission.
    DlRawS1ap,
    /// Transport layer hook (e.g., SCTP `ABORT` injection).
    Transport,
}

impl HookPoint {
    /// Returns a unique single-bit mask used for the lock-free `AtomicU8` fast-path filter.
    pub(crate) const fn bit(self) -> u8 {
        match self {
            Self::UlRawS1ap => 1 << 0,
            Self::UlTypedS1ap => 1 << 1,
            Self::DlTypedS1ap => 1 << 2,
            Self::DlRawS1ap => 1 << 3,
            Self::Transport => 1 << 4,
        }
    }
}

/// 1-based inclusive hit range filter so a rule can fire on e.g. hits `1..=3` and then auto-recover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HitRange {
    /// 1-based inclusive starting hit count (must be `>= 1`).
    pub from: u64,
    /// Optional 1-based inclusive ending hit count (`None` = fire indefinitely starting from `from`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<u64>,
}

impl HitRange {
    /// Creates a new 1-based inclusive hit range.
    pub const fn new(from: u64, to: Option<u64>) -> Self {
        Self { from, to }
    }

    /// Creates a hit range that matches only the `n`-th hit (1-based).
    pub const fn single(n: u64) -> Self {
        Self {
            from: n,
            to: Some(n),
        }
    }

    /// Returns `true` if the range is valid (`from >= 1` and `from <= to` when `to` is `Some`).
    pub const fn is_valid(self) -> bool {
        if self.from < 1 {
            return false;
        }
        match self.to {
            Some(end) => self.from <= end,
            None => true,
        }
    }

    /// Returns `true` if the 1-based `hit_number` falls within this inclusive range.
    pub const fn contains(self, hit_number: u64) -> bool {
        if hit_number < self.from {
            return false;
        }
        match self.to {
            Some(end) => hit_number <= end,
            None => true,
        }
    }
}

/// Multi-criteria rule matcher. Omitted (`None`) fields act as wildcards.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultMatcher {
    /// Optional exact eNB identifier match (ASCII case-insensitive, e.g. `"0x00102"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enb_id: Option<String>,
    /// Optional exact IMSI match (e.g. `"001010000000001"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imsi: Option<String>,
    /// Optional IMSI prefix match (e.g. `"00101"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imsi_prefix: Option<String>,
    /// Optional S1AP numeric `ProcedureCode` filter (e.g. `50` for `E-RABModificationIndication`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s1ap_procedure_code: Option<u8>,
    /// Optional S1AP PDU choice filter: `"initiating"`, `"successful_outcome"`, or `"unsuccessful_outcome"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s1ap_pdu_choice: Option<String>,
    /// Optional NAS message type octet filter (e.g. `0x52` for `AuthenticationRequest`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nas_msg_type: Option<u8>,
    /// Optional 1-based inclusive hit count filter applied after all other matcher fields match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nth_hit: Option<HitRange>,
}

/// Action executed when a [`FaultRule`] matches and passes `nth_hit` filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FaultAction {
    /// Silently drop the message/frame.
    Drop,
    /// Inject a processing/transmission delay uniformly sampled from `min..=max` milliseconds.
    DelayMs { min: u64, max: u64 },
    /// Replace the S1AP `Cause` IE (`id = 2`) if present, or insert it if absent.
    ReplaceS1apCause { cause: Cause },
    /// Replace (or insert if absent) an S1AP IE by numeric ID using raw APER Open Type hex bytes.
    ReplaceS1apIeRaw {
        ie_id: u16,
        criticality: Criticality,
        raw_hex: String,
    },
    /// Remove the first S1AP IE with the given numeric `ProtocolIE-ID`.
    RemoveS1apIe { ie_id: u16 },
    /// Append an unknown/arbitrary S1AP IE with custom criticality and raw APER Open Type hex bytes.
    InjectUnknownIe {
        ie_id: u16,
        criticality: Criticality,
        raw_hex: String,
    },
    /// XOR-flip a single byte at `offset` in raw S1AP APER bytes (`byte ^= xor_mask`).
    CorruptBytes { offset: usize, xor_mask: u8 },
    /// Truncate raw S1AP APER bytes to at most `max_len` bytes.
    TruncateBytes { max_len: usize },
    /// Abort the SCTP association immediately, optionally carrying raw SCTP error cause hex bytes.
    ForceSctpAbort {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cause_hex: Option<String>,
    },
    /// Signal the MME FSM to corrupt the EPS AKA `AUTN` `MAC-A` field.
    AuthBadMac,
    /// Signal the MME FSM to corrupt the downlink NAS integrity `MAC-I` field.
    NasBadMac,
}

impl FaultAction {
    /// Returns `true` if this action is a crypto-layer MAC corruption directive.
    pub(crate) const fn is_crypto_flag(&self) -> bool {
        matches!(self, Self::AuthBadMac | Self::NasBadMac)
    }
}

const fn default_enabled() -> bool {
    true
}

/// A complete programmable fault-injection rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultRule {
    /// Unique identifier for CRUD operations and audit logging.
    pub id: String,
    /// Whether the rule is currently active.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Evaluation priority: higher numeric values execute first (ties broken by `id` ascending).
    #[serde(default)]
    pub priority: i32,
    /// Layer/hook at which this rule is evaluated.
    pub hook_point: HookPoint,
    /// Criteria determining whether this rule matches a given signaling event.
    #[serde(default)]
    pub matcher: FaultMatcher,
    /// Ordered list of fault actions applied when the rule fires.
    #[serde(default)]
    pub actions: Vec<FaultAction>,
}

impl FaultRule {
    /// Validates rule syntax, ranges, PDU choice strings, and hex payloads.
    pub fn validate(&self) -> Result<(), FaultError> {
        if self.id.trim().is_empty() {
            return Err(FaultError::EmptyRuleId);
        }

        if let Some(range) = self.matcher.nth_hit {
            if !range.is_valid() {
                return Err(FaultError::InvalidHitRange {
                    rule_id: self.id.clone(),
                    from: range.from,
                    to: range.to,
                });
            }
        }

        if let Some(choice) = &self.matcher.s1ap_pdu_choice {
            if normalize_pdu_choice(choice).is_none() {
                return Err(FaultError::InvalidPduChoice {
                    rule_id: self.id.clone(),
                    value: choice.clone(),
                });
            }
        }

        for action in &self.actions {
            match action {
                FaultAction::DelayMs { min, max } if min > max => {
                    return Err(FaultError::InvalidDelayRange {
                        rule_id: self.id.clone(),
                        min: *min,
                        max: *max,
                    });
                }
                FaultAction::ReplaceS1apIeRaw { raw_hex, .. }
                | FaultAction::InjectUnknownIe { raw_hex, .. } => {
                    let _ = decode_hex_bytes(raw_hex, &self.id, "raw_hex")?;
                }
                FaultAction::ForceSctpAbort {
                    cause_hex: Some(cause_hex),
                } => {
                    let _ = decode_hex_bytes(cause_hex, &self.id, "cause_hex")?;
                }
                _ => {}
            }
        }

        Ok(())
    }

    /// Returns `true` if any action in this rule is a crypto MAC corruption directive.
    pub(crate) fn has_crypto_action(&self) -> bool {
        self.actions.iter().any(FaultAction::is_crypto_flag)
    }
}

/// Rule definition paired with live atomic match/application counters (exposed to `mme-api`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultRuleStatus {
    /// Current rule configuration.
    pub rule: FaultRule,
    /// Total number of events that matched the rule's hook point and matcher criteria (before `nth_hit`).
    pub total_matches: u64,
    /// Total number of events where the rule's actions were actually applied (after `nth_hit`).
    pub applied_hits: u64,
}

/// Converts a strongly-typed [`PduChoice`] into its canonical matcher string.
pub const fn pdu_choice_str(choice: PduChoice) -> &'static str {
    match choice {
        PduChoice::InitiatingMessage => "initiating",
        PduChoice::SuccessfulOutcome => "successful_outcome",
        PduChoice::UnsuccessfulOutcome => "unsuccessful_outcome",
    }
}

/// Normalizes user-supplied PDU choice labels into canonical snake_case forms.
///
/// Accepts `"initiating"` / `"initiating_message"` / `"InitiatingMessage"`,
/// `"successful_outcome"` / `"SuccessfulOutcome"`, and
/// `"unsuccessful_outcome"` / `"UnsuccessfulOutcome"` (ASCII case-insensitive).
pub fn normalize_pdu_choice(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("initiating")
        || trimmed.eq_ignore_ascii_case("initiating_message")
        || trimmed.eq_ignore_ascii_case("initiatingmessage")
    {
        Some("initiating")
    } else if trimmed.eq_ignore_ascii_case("successful_outcome")
        || trimmed.eq_ignore_ascii_case("successfuloutcome")
    {
        Some("successful_outcome")
    } else if trimmed.eq_ignore_ascii_case("unsuccessful_outcome")
        || trimmed.eq_ignore_ascii_case("unsuccessfuloutcome")
    {
        Some("unsuccessful_outcome")
    } else {
        None
    }
}

/// Decodes a hex string (with optional `0x` / `0X` prefix) into `Bytes`.
pub(crate) fn decode_hex_bytes(
    input: &str,
    rule_id: &str,
    field: &'static str,
) -> Result<Bytes, FaultError> {
    let trimmed = input.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let vec = hex::decode(stripped).map_err(|e| FaultError::InvalidHex {
        rule_id: rule_id.to_owned(),
        field,
        reason: e.to_string(),
    })?;
    Ok(Bytes::from(vec))
}

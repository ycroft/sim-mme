//! Typed error definitions for `mme-fault`.

use thiserror::Error;

/// Errors returned by fault rule validation, CRUD operations, and pipeline evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FaultError {
    /// A rule was submitted with an empty or whitespace-only identifier.
    #[error("fault rule id must not be empty")]
    EmptyRuleId,

    /// Attempted to update or enable/disable a rule that does not exist.
    #[error("fault rule '{rule_id}' not found")]
    RuleNotFound { rule_id: String },

    /// A rule configured an invalid 1-based inclusive `HitRange` (`from == 0` or `from > to`).
    #[error(
        "invalid hit range in rule '{rule_id}': from={from}, to={to:?} (must be 1-based and from <= to)"
    )]
    InvalidHitRange {
        rule_id: String,
        from: u64,
        to: Option<u64>,
    },

    /// A `DelayMs` action configured `min > max`.
    #[error("invalid delay range in rule '{rule_id}': min={min} > max={max}")]
    InvalidDelayRange {
        rule_id: String,
        min: u64,
        max: u64,
    },

    /// A hex payload string (`raw_hex` or `cause_hex`) failed hex decoding.
    #[error("invalid hex string in rule '{rule_id}' field '{field}': {reason}")]
    InvalidHex {
        rule_id: String,
        field: &'static str,
        reason: String,
    },

    /// An unrecognized `s1ap_pdu_choice` matcher value was configured.
    #[error(
        "invalid s1ap_pdu_choice '{value}' in rule '{rule_id}' (expected 'initiating', 'successful_outcome', or 'unsuccessful_outcome')"
    )]
    InvalidPduChoice { rule_id: String, value: String },
}

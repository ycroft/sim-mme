//! `mme-fault` — Programmable 4-layer fault & anomaly injection engine.
//!
//! Provides a thread-safe, zero-contention interceptor pipeline across 4+1 protocol layers
//! (see `docs/requirements/03-3gpp-protocol-and-fsm.md` §5):
//! - **Hook 1 (`UlRawS1ap`)**: Uplink raw S1AP bytes before APER decode.
//! - **Hook 2 (`UlTypedS1ap`)**: Uplink decoded [`mme_s1ap::S1apPdu`] before MME FSM handling.
//! - **Hook 3 (`DlTypedS1ap`)**: Downlink [`mme_s1ap::S1apPdu`] after FSM handling (Cause override,
//!   mandatory IE removal, unknown IE injection, raw IE replacement, crypto MAC corruption flags).
//! - **Hook 4 (`DlRawS1ap`)**: Downlink APER wire bytes before SCTP send (XOR bit-flip, truncation,
//!   drop, delay).
//! - **Transport (`Transport`)**: Forced SCTP `ABORT` injection.

pub mod engine;
pub mod error;
pub mod rule;

pub use engine::{
    CryptoFaultFlags, FaultContext, FaultEngine, FaultEvalResult, FaultOutcome, RawFaultResult,
    TypedFaultResult,
};
pub use error::FaultError;
pub use rule::{
    normalize_pdu_choice, pdu_choice_str, FaultAction, FaultMatcher, FaultRule, FaultRuleStatus,
    HitRange, HookPoint,
};

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for workspace diagnostics.
pub fn health_status() -> &'static str {
    "mme-fault: 4-layer programmable fault engine ready (M1)"
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use mme_common::PlmnId;
    use mme_s1ap::{
        Cause, CauseMisc, CauseProtocol, CauseRadioNetwork, Criticality, IeValue, ProcedureCode,
        ProtocolIeId, S1SetupFailure, S1SetupResponse, S1apIe, S1apPdu, ServedGummeiItem,
    };

    use super::*;

    fn sample_s1_setup_response() -> S1apPdu {
        let plmn = PlmnId::parse("001", "01").expect("valid test PLMN");
        S1SetupResponse {
            mme_name: Some("mme-sim-01".to_owned()),
            served_gummeis: vec![ServedGummeiItem {
                served_plmns: vec![plmn],
                served_group_ids: vec![1],
                served_mmecs: vec![1],
            }],
            relative_mme_capacity: 100,
        }
        .to_pdu()
    }

    fn sample_s1_setup_failure() -> S1apPdu {
        S1SetupFailure {
            cause: Cause::Misc(CauseMisc::ControlProcessingOverload),
            time_to_wait: None,
            criticality_diagnostics: None,
        }
        .to_pdu()
    }

    #[test]
    fn health_marker_and_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<FaultEngine>();

        assert_eq!(CRATE_NAME, "mme-fault");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }

    #[test]
    fn fast_path_empty_engine_returns_untouched() {
        let engine = FaultEngine::new();
        assert!(engine.is_empty());
        assert!(!engine.has_active_rules());

        let pdu = sample_s1_setup_response();
        let ctx = FaultContext::from_s1ap_pdu(&pdu)
            .with_enb_id("0x00102")
            .with_imsi("001010000000001");

        let typed = engine
            .evaluate_typed_s1ap(HookPoint::DlTypedS1ap, &ctx, pdu.clone())
            .expect("empty engine evaluation succeeds");
        assert_eq!(typed.outcome, FaultOutcome::Pass(pdu));
        assert_eq!(typed.delay_ms, 0);
        assert!(typed.applied_rules.is_empty());
        assert!(!typed.auth_bad_mac);
        assert!(!typed.nas_bad_mac);

        let payload = Bytes::from_static(b"\x00\x11\x00\x05\x01\x02\x03\x04\x05");
        let raw = engine
            .evaluate_raw_bytes(HookPoint::DlRawS1ap, &ctx, payload.clone())
            .expect("empty engine raw evaluation succeeds");
        assert_eq!(raw.outcome, FaultOutcome::Pass(payload));
        assert_eq!(raw.delay_ms, 0);
        assert!(raw.applied_rules.is_empty());

        let flags = engine.check_crypto_flags(&ctx);
        assert!(!flags.any());
        assert!(flags.applied_rules.is_empty());
    }

    #[test]
    fn priority_ordering_and_nth_hit_auto_recovery() {
        let engine = FaultEngine::new();

        // Lower priority rule runs second: replaces Cause to Unspecified
        engine
            .upsert_rule(FaultRule {
                id: "rule-low".to_owned(),
                enabled: true,
                priority: 10,
                hook_point: HookPoint::DlTypedS1ap,
                matcher: FaultMatcher {
                    s1ap_procedure_code: Some(ProcedureCode::S1Setup.as_u8()),
                    nth_hit: Some(HitRange::new(1, Some(2))),
                    ..Default::default()
                },
                actions: vec![
                    FaultAction::DelayMs { min: 50, max: 50 },
                    FaultAction::ReplaceS1apCause {
                        cause: Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
                    },
                ],
            })
            .expect("valid low-priority rule");

        // Higher priority rule runs first: sets delay 100ms and Cause to HardwareFailure
        engine
            .upsert_rule(FaultRule {
                id: "rule-high".to_owned(),
                enabled: true,
                priority: 100,
                hook_point: HookPoint::DlTypedS1ap,
                matcher: FaultMatcher {
                    s1ap_procedure_code: Some(ProcedureCode::S1Setup.as_u8()),
                    nth_hit: Some(HitRange::new(1, Some(2))),
                    ..Default::default()
                },
                actions: vec![
                    FaultAction::DelayMs { min: 100, max: 100 },
                    FaultAction::ReplaceS1apCause {
                        cause: Cause::Misc(CauseMisc::HardwareFailure),
                    },
                ],
            })
            .expect("valid high-priority rule");

        // Verify list_rules returns highest priority first
        let listed = engine.list_rules();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].rule.id, "rule-high");
        assert_eq!(listed[1].rule.id, "rule-low");

        let ctx = FaultContext::new().with_enb_id("0x00102");

        // Hit 1: both fire in order [rule-high, rule-low]
        let r1 = engine
            .evaluate_typed_s1ap(HookPoint::DlTypedS1ap, &ctx, sample_s1_setup_failure())
            .expect("hit 1 succeeds");
        assert_eq!(r1.applied_rules, vec!["rule-high", "rule-low"]);
        assert_eq!(r1.delay_ms, 150);
        let pdu1 = r1.outcome.into_pass().expect("hit 1 passes");
        let parsed1 = S1SetupFailure::from_pdu(&pdu1).expect("valid S1SetupFailure");
        // rule-low ran second, so final Cause is RadioNetwork::Unspecified
        assert_eq!(
            parsed1.cause,
            Cause::RadioNetwork(CauseRadioNetwork::Unspecified)
        );

        // Hit 2: both fire again
        let r2 = engine
            .evaluate_typed_s1ap(HookPoint::DlTypedS1ap, &ctx, sample_s1_setup_failure())
            .expect("hit 2 succeeds");
        assert_eq!(r2.applied_rules, vec!["rule-high", "rule-low"]);
        assert_eq!(r2.delay_ms, 150);

        // Hit 3: outside nth_hit 1..=2 -> auto-recovers cleanly!
        let orig = sample_s1_setup_failure();
        let r3 = engine
            .evaluate_typed_s1ap(HookPoint::DlTypedS1ap, &ctx, orig.clone())
            .expect("hit 3 succeeds");
        assert!(r3.applied_rules.is_empty());
        assert_eq!(r3.delay_ms, 0);
        assert_eq!(r3.outcome, FaultOutcome::Pass(orig));

        // Verify telemetry counters: 3 total matches, 2 applied hits
        let high_status = engine.get_rule("rule-high").expect("rule-high exists");
        assert_eq!(high_status.total_matches, 3);
        assert_eq!(high_status.applied_hits, 2);
    }

    #[test]
    fn typed_s1ap_mutations_replace_cause_remove_ie_and_inject_unknown_ie_aper_roundtrip() {
        let engine = FaultEngine::new();

        engine
            .upsert_rule(FaultRule {
                id: "rule-mutate-s1ap".to_owned(),
                enabled: true,
                priority: 50,
                hook_point: HookPoint::DlTypedS1ap,
                matcher: FaultMatcher {
                    s1ap_procedure_code: Some(ProcedureCode::S1Setup.as_u8()),
                    s1ap_pdu_choice: Some("successful_outcome".to_owned()),
                    ..Default::default()
                },
                actions: vec![
                    // Insert Cause IE (id=2) even though S1SetupResponse does not normally carry it
                    FaultAction::ReplaceS1apCause {
                        cause: Cause::Protocol(CauseProtocol::SemanticError),
                    },
                    // Remove mandatory ServedGUMMEIs IE (id=105)
                    FaultAction::RemoveS1apIe {
                        ie_id: ProtocolIeId::ServedGummeis.as_u16(),
                    },
                    // Inject unknown vendor IE id=9999 with criticality=Ignore
                    FaultAction::InjectUnknownIe {
                        ie_id: 9999,
                        criticality: Criticality::Ignore,
                        raw_hex: "deadbeef".to_owned(),
                    },
                    // Inject second unknown IE id=10000 with criticality=Reject
                    FaultAction::InjectUnknownIe {
                        ie_id: 10000,
                        criticality: Criticality::Reject,
                        raw_hex: "0x010203".to_owned(),
                    },
                ],
            })
            .expect("valid mutation rule");

        let pdu = sample_s1_setup_response();
        let ctx = FaultContext::new();
        let res = engine
            .evaluate_typed_s1ap(HookPoint::DlTypedS1ap, &ctx, pdu)
            .expect("evaluation succeeds");
        assert_eq!(res.applied_rules, vec!["rule-mutate-s1ap"]);

        let mutated = res.outcome.into_pass().expect("mutated PDU passes");

        // Mandatory IE ServedGUMMEIs (105) was removed, so strict typed parser rejects it
        assert!(mutated.find_ie(ProtocolIeId::ServedGummeis).is_none());
        assert!(S1SetupResponse::from_pdu(&mutated).is_err());

        // Cause IE (id=2) was inserted with Protocol::SemanticError
        let cause_field = mutated.find_ie(ProtocolIeId::Cause).expect("Cause present");
        assert_eq!(
            cause_field.value,
            IeValue::Typed(S1apIe::Cause(Cause::Protocol(CauseProtocol::SemanticError)))
        );

        // Re-encode to ITU-T X.691 APER wire bytes and decode back!
        let wire = mutated.encode().expect("mutated PDU APER encodes cleanly");
        let decoded = S1apPdu::decode(&wire).expect("mutated PDU APER decodes cleanly");

        // Verify injected unknown IEs survived APER round-trip losslessly!
        let ie_9999 = decoded
            .find_ie_by_id(9999)
            .expect("injected IE 9999 present after APER roundtrip");
        assert_eq!(ie_9999.criticality, Criticality::Ignore);
        assert_eq!(
            ie_9999.value,
            IeValue::Raw(Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF]))
        );

        let ie_10000 = decoded
            .find_ie_by_id(10000)
            .expect("injected IE 10000 present after APER roundtrip");
        assert_eq!(ie_10000.criticality, Criticality::Reject);
        assert_eq!(
            ie_10000.value,
            IeValue::Raw(Bytes::from_static(&[0x01, 0x02, 0x03]))
        );

        let decoded_cause = decoded
            .find_ie(ProtocolIeId::Cause)
            .expect("Cause present after APER roundtrip");
        assert_eq!(
            decoded_cause.value,
            IeValue::Typed(S1apIe::Cause(Cause::Protocol(CauseProtocol::SemanticError)))
        );
    }

    #[test]
    fn typed_s1ap_replace_ie_raw() {
        let engine = FaultEngine::new();
        engine
            .upsert_rule(FaultRule {
                id: "rule-raw-ie".to_owned(),
                enabled: true,
                priority: 10,
                hook_point: HookPoint::DlTypedS1ap,
                matcher: FaultMatcher::default(),
                actions: vec![FaultAction::ReplaceS1apIeRaw {
                    ie_id: ProtocolIeId::RelativeMmeCapacity.as_u16(),
                    criticality: Criticality::Reject,
                    raw_hex: "ff".to_owned(),
                }],
            })
            .expect("valid rule");

        let res = engine
            .evaluate_typed_s1ap(
                HookPoint::DlTypedS1ap,
                &FaultContext::new(),
                sample_s1_setup_response(),
            )
            .expect("eval succeeds");
        let mutated = res.outcome.into_pass().expect("pass");
        let cap_ie = mutated
            .find_ie(ProtocolIeId::RelativeMmeCapacity)
            .expect("RelativeMMECapacity present");
        assert_eq!(cap_ie.criticality, Criticality::Reject);
        assert_eq!(cap_ie.value, IeValue::Raw(Bytes::from_static(&[0xFF])));

        // Re-encode & decode: RelativeMMECapacity=0xFF decodes as typed u8(255)
        let wire = mutated.encode().expect("encode");
        let decoded = S1apPdu::decode(&wire).expect("decode");
        let parsed = S1SetupResponse::from_pdu(&decoded).expect("valid response");
        assert_eq!(parsed.relative_mme_capacity, 255);
    }

    #[test]
    fn raw_bytes_corrupt_truncate_drop_delay_and_sctp_abort() {
        let engine = FaultEngine::new();
        let ctx = FaultContext::new()
            .with_enb_id("0x00102")
            .with_imsi("001010000000001");

        // 1. CorruptBytes + TruncateBytes + DelayMs
        engine
            .upsert_rule(FaultRule {
                id: "raw-corrupt".to_owned(),
                enabled: true,
                priority: 100,
                hook_point: HookPoint::DlRawS1ap,
                matcher: FaultMatcher {
                    imsi_prefix: Some("00101".to_owned()),
                    ..Default::default()
                },
                actions: vec![
                    FaultAction::CorruptBytes {
                        offset: 2,
                        xor_mask: 0xFF,
                    },
                    // Out-of-bounds offset must not panic
                    FaultAction::CorruptBytes {
                        offset: 999,
                        xor_mask: 0xAA,
                    },
                    FaultAction::TruncateBytes { max_len: 5 },
                    FaultAction::DelayMs { min: 20, max: 40 },
                ],
            })
            .expect("valid raw rule");

        let input = Bytes::from_static(&[0x00, 0x11, 0x55, 0x33, 0x44, 0x66, 0x77]);
        let res = engine
            .evaluate_raw_bytes(HookPoint::DlRawS1ap, &ctx, input.clone())
            .expect("raw eval succeeds");
        assert_eq!(res.applied_rules, vec!["raw-corrupt"]);
        assert!((20..=40).contains(&res.delay_ms));
        assert_eq!(
            res.outcome,
            FaultOutcome::Pass(Bytes::from_static(&[0x00, 0x11, 0xAA, 0x33, 0x44]))
        );

        // 2. Drop stops lower-priority rules
        engine.clear_all();
        engine
            .upsert_rule(FaultRule {
                id: "drop-high".to_owned(),
                enabled: true,
                priority: 200,
                hook_point: HookPoint::UlRawS1ap,
                matcher: FaultMatcher::default(),
                actions: vec![FaultAction::DelayMs { min: 15, max: 15 }, FaultAction::Drop],
            })
            .expect("valid drop rule");
        engine
            .upsert_rule(FaultRule {
                id: "after-drop".to_owned(),
                enabled: true,
                priority: 100,
                hook_point: HookPoint::UlRawS1ap,
                matcher: FaultMatcher::default(),
                actions: vec![FaultAction::DelayMs { min: 99, max: 99 }],
            })
            .expect("valid low rule");

        let drop_res = engine
            .evaluate_raw_bytes(HookPoint::UlRawS1ap, &ctx, input.clone())
            .expect("drop eval succeeds");
        assert_eq!(
            drop_res.outcome,
            FaultOutcome::Drop {
                applied_rules: vec!["drop-high".to_owned()]
            }
        );
        assert_eq!(drop_res.delay_ms, 15);
        assert_eq!(
            engine
                .get_rule("after-drop")
                .expect("rule exists")
                .total_matches,
            0
        );

        // 3. ForceSctpAbort with custom cause_hex
        engine.clear_all();
        engine
            .upsert_rule(FaultRule {
                id: "sctp-abort".to_owned(),
                enabled: true,
                priority: 50,
                hook_point: HookPoint::Transport,
                matcher: FaultMatcher {
                    enb_id: Some("0X00102".to_owned()), // case-insensitive check
                    ..Default::default()
                },
                actions: vec![FaultAction::ForceSctpAbort {
                    cause_hex: Some("000c0004".to_owned()),
                }],
            })
            .expect("valid abort rule");

        let abort_res = engine
            .evaluate_raw_bytes(HookPoint::Transport, &ctx, input)
            .expect("abort eval succeeds");
        assert_eq!(
            abort_res.outcome,
            FaultOutcome::AbortSctp {
                cause: Some(Bytes::from_static(&[0x00, 0x0c, 0x00, 0x04])),
                applied_rules: vec!["sctp-abort".to_owned()],
            }
        );
    }

    #[test]
    fn crypto_flags_and_crud_lifecycle() {
        let engine = FaultEngine::new();
        engine
            .upsert_rule(FaultRule {
                id: "bad-auth-mac".to_owned(),
                enabled: true,
                priority: 10,
                hook_point: HookPoint::DlTypedS1ap,
                matcher: FaultMatcher {
                    imsi: Some("001010000000001".to_owned()),
                    nas_msg_type: Some(0x52),
                    ..Default::default()
                },
                actions: vec![FaultAction::AuthBadMac, FaultAction::NasBadMac],
            })
            .expect("valid crypto rule");

        let matching_ctx = FaultContext::new()
            .with_imsi("001010000000001")
            .with_nas_msg_type(0x52);
        let non_matching_ctx = FaultContext::new()
            .with_imsi("001010000000002")
            .with_nas_msg_type(0x52);

        assert!(!engine.check_crypto_flags(&non_matching_ctx).any());

        let flags = engine.check_crypto_flags(&matching_ctx);
        assert!(flags.auth_bad_mac);
        assert!(flags.nas_bad_mac);
        assert_eq!(flags.applied_rules, vec!["bad-auth-mac"]);

        // Disable preserves counters and activates fast-path bypass
        engine
            .set_enabled("bad-auth-mac", false)
            .expect("set_enabled succeeds");
        assert!(!engine.has_active_rules());
        assert!(!engine.check_crypto_flags(&matching_ctx).any());
        let status = engine.get_rule("bad-auth-mac").expect("still registered");
        assert!(!status.rule.enabled);
        assert_eq!(status.applied_hits, 1);

        // Removing nonexistent rule returns None; set_enabled returns RuleNotFound
        assert!(engine.remove_rule("missing").is_none());
        assert!(matches!(
            engine.set_enabled("missing", true),
            Err(FaultError::RuleNotFound { .. })
        ));

        let removed = engine.remove_rule("bad-auth-mac").expect("removed");
        assert_eq!(removed.applied_hits, 1);
        assert!(engine.is_empty());
    }

    #[test]
    fn rule_validation_rejects_invalid_inputs() {
        let engine = FaultEngine::new();

        // Empty id
        assert_eq!(
            engine.upsert_rule(FaultRule {
                id: "   ".to_owned(),
                enabled: true,
                priority: 0,
                hook_point: HookPoint::DlRawS1ap,
                matcher: FaultMatcher::default(),
                actions: vec![FaultAction::Drop],
            }),
            Err(FaultError::EmptyRuleId)
        );

        // Invalid HitRange (from = 0)
        assert!(matches!(
            engine.upsert_rule(FaultRule {
                id: "bad-hit".to_owned(),
                enabled: true,
                priority: 0,
                hook_point: HookPoint::DlRawS1ap,
                matcher: FaultMatcher {
                    nth_hit: Some(HitRange::new(0, Some(2))),
                    ..Default::default()
                },
                actions: vec![FaultAction::Drop],
            }),
            Err(FaultError::InvalidHitRange { .. })
        ));

        // Invalid HitRange (from > to)
        assert!(matches!(
            engine.upsert_rule(FaultRule {
                id: "bad-hit-2".to_owned(),
                enabled: true,
                priority: 0,
                hook_point: HookPoint::DlRawS1ap,
                matcher: FaultMatcher {
                    nth_hit: Some(HitRange::new(5, Some(2))),
                    ..Default::default()
                },
                actions: vec![FaultAction::Drop],
            }),
            Err(FaultError::InvalidHitRange { .. })
        ));

        // Invalid DelayMs (min > max)
        assert!(matches!(
            engine.upsert_rule(FaultRule {
                id: "bad-delay".to_owned(),
                enabled: true,
                priority: 0,
                hook_point: HookPoint::DlRawS1ap,
                matcher: FaultMatcher::default(),
                actions: vec![FaultAction::DelayMs { min: 500, max: 100 }],
            }),
            Err(FaultError::InvalidDelayRange { .. })
        ));

        // Invalid hex
        assert!(matches!(
            engine.upsert_rule(FaultRule {
                id: "bad-hex".to_owned(),
                enabled: true,
                priority: 0,
                hook_point: HookPoint::DlTypedS1ap,
                matcher: FaultMatcher::default(),
                actions: vec![FaultAction::InjectUnknownIe {
                    ie_id: 9999,
                    criticality: Criticality::Ignore,
                    raw_hex: "not-valid-hex!".to_owned(),
                }],
            }),
            Err(FaultError::InvalidHex { .. })
        ));

        // Invalid s1ap_pdu_choice
        assert!(matches!(
            engine.upsert_rule(FaultRule {
                id: "bad-choice".to_owned(),
                enabled: true,
                priority: 0,
                hook_point: HookPoint::DlTypedS1ap,
                matcher: FaultMatcher {
                    s1ap_pdu_choice: Some("unknown_choice".to_owned()),
                    ..Default::default()
                },
                actions: vec![FaultAction::Drop],
            }),
            Err(FaultError::InvalidPduChoice { .. })
        ));
    }

    #[test]
    fn fault_rule_json_serde_roundtrip() {
        let rule = FaultRule {
            id: "rule-endc-reject-erab-mod".to_owned(),
            enabled: true,
            priority: 100,
            hook_point: HookPoint::DlTypedS1ap,
            matcher: FaultMatcher {
                enb_id: Some("0x00102".to_owned()),
                imsi: None,
                imsi_prefix: Some("00101".to_owned()),
                s1ap_procedure_code: Some(50),
                s1ap_pdu_choice: Some("successful_outcome".to_owned()),
                nas_msg_type: Some(0x52),
                nth_hit: Some(HitRange::new(1, Some(3))),
            },
            actions: vec![
                FaultAction::Drop,
                FaultAction::DelayMs {
                    min: 100,
                    max: 1500,
                },
                FaultAction::ReplaceS1apCause {
                    cause: Cause::RadioNetwork(CauseRadioNetwork::RadioResourcesNotAvailable),
                },
                FaultAction::ReplaceS1apIeRaw {
                    ie_id: 2,
                    criticality: Criticality::Ignore,
                    raw_hex: "0000".to_owned(),
                },
                FaultAction::RemoveS1apIe { ie_id: 66 },
                FaultAction::InjectUnknownIe {
                    ie_id: 9999,
                    criticality: Criticality::Reject,
                    raw_hex: "deadbeef".to_owned(),
                },
                FaultAction::CorruptBytes {
                    offset: 4,
                    xor_mask: 0x80,
                },
                FaultAction::TruncateBytes { max_len: 12 },
                FaultAction::ForceSctpAbort {
                    cause_hex: Some("00010004".to_owned()),
                },
                FaultAction::AuthBadMac,
                FaultAction::NasBadMac,
            ],
        };

        let json = serde_json::to_string_pretty(&rule).expect("serialize FaultRule to JSON");
        let decoded: FaultRule =
            serde_json::from_str(&json).expect("deserialize FaultRule from JSON");
        assert_eq!(decoded, rule);
        assert!(decoded.validate().is_ok());

        // Also round-trip FaultRuleStatus
        let status = FaultRuleStatus {
            rule,
            total_matches: 7,
            applied_hits: 3,
        };
        let status_json = serde_json::to_string(&status).expect("serialize FaultRuleStatus");
        let decoded_status: FaultRuleStatus =
            serde_json::from_str(&status_json).expect("deserialize FaultRuleStatus");
        assert_eq!(decoded_status, status);
    }

    #[tokio::test]
    async fn concurrent_evaluations_accurate_atomic_hit_counts_and_async_delay() {
        use std::sync::Arc;

        let engine = Arc::new(FaultEngine::new());
        engine
            .upsert_rule(FaultRule {
                id: "concurrent-hit-limit".to_owned(),
                enabled: true,
                priority: 10,
                hook_point: HookPoint::UlRawS1ap,
                matcher: FaultMatcher {
                    nth_hit: Some(HitRange::new(1, Some(10))),
                    ..Default::default()
                },
                actions: vec![FaultAction::Drop],
            })
            .expect("valid rule");

        let mut handles = Vec::new();
        for _ in 0..4 {
            let eng = Arc::clone(&engine);
            handles.push(tokio::spawn(async move {
                let ctx = FaultContext::new();
                let mut dropped = 0usize;
                for _ in 0..10 {
                    let res = eng
                        .evaluate_raw_bytes(HookPoint::UlRawS1ap, &ctx, Bytes::from_static(b"ok"))
                        .expect("eval succeeds");
                    if res.outcome.is_drop() {
                        dropped += 1;
                    }
                }
                dropped
            }));
        }

        let mut total_dropped = 0usize;
        for h in handles {
            total_dropped += h.await.expect("task join");
        }
        assert_eq!(total_dropped, 10);

        let status = engine
            .get_rule("concurrent-hit-limit")
            .expect("rule present");
        assert_eq!(status.total_matches, 40);
        assert_eq!(status.applied_hits, 10);

        // Smoke-test zero-delay async helper
        FaultEngine::apply_delay(0).await;
    }

    #[test]
    fn pure_crypto_rule_single_counted_and_honors_nth_hit() {
        let engine = FaultEngine::new();
        engine
            .upsert_rule(FaultRule {
                id: "pure-auth-bad-mac".to_owned(),
                enabled: true,
                priority: 50,
                hook_point: HookPoint::DlTypedS1ap,
                matcher: FaultMatcher {
                    imsi: Some("001010000000001".to_owned()),
                    nas_msg_type: Some(0x52),
                    nth_hit: Some(HitRange::new(1, Some(2))),
                    ..Default::default()
                },
                actions: vec![FaultAction::AuthBadMac],
            })
            .expect("valid pure crypto rule");

        let ctx = FaultContext::new()
            .with_imsi("001010000000001")
            .with_nas_msg_type(0x52);

        // Call 1: fires in check_crypto_flags, skipped in evaluate_typed_s1ap -> (1, 1)
        let f1 = engine.check_crypto_flags(&ctx);
        assert!(f1.auth_bad_mac);
        assert_eq!(f1.applied_rules, vec!["pure-auth-bad-mac"]);
        let e1 = engine
            .evaluate_typed_s1ap(HookPoint::DlTypedS1ap, &ctx, sample_s1_setup_response())
            .expect("eval 1");
        assert!(e1.applied_rules.is_empty());
        assert_eq!(e1.delay_ms, 0);
        let st1 = engine.get_rule("pure-auth-bad-mac").expect("rule exists");
        assert_eq!(st1.total_matches, 1);
        assert_eq!(st1.applied_hits, 1);

        // Call 2: fires again -> (2, 2)
        let f2 = engine.check_crypto_flags(&ctx);
        assert!(f2.auth_bad_mac);
        assert_eq!(f2.applied_rules, vec!["pure-auth-bad-mac"]);
        let e2 = engine
            .evaluate_typed_s1ap(HookPoint::DlTypedS1ap, &ctx, sample_s1_setup_response())
            .expect("eval 2");
        assert!(e2.applied_rules.is_empty());
        let st2 = engine.get_rule("pure-auth-bad-mac").expect("rule exists");
        assert_eq!(st2.total_matches, 2);
        assert_eq!(st2.applied_hits, 2);

        // Call 3: outside nth_hit(1..=2) -> stops firing, counters -> (3, 2)
        let f3 = engine.check_crypto_flags(&ctx);
        assert!(!f3.auth_bad_mac);
        assert!(f3.applied_rules.is_empty());
        let e3 = engine
            .evaluate_typed_s1ap(HookPoint::DlTypedS1ap, &ctx, sample_s1_setup_response())
            .expect("eval 3");
        assert!(e3.applied_rules.is_empty());
        let st3 = engine.get_rule("pure-auth-bad-mac").expect("rule exists");
        assert_eq!(st3.total_matches, 3);
        assert_eq!(st3.applied_hits, 2);
    }

    #[test]
    fn mixed_crypto_and_signaling_rule_no_double_counting_and_honors_nth_hit() {
        let engine = FaultEngine::new();
        engine
            .upsert_rule(FaultRule {
                id: "mixed-auth-delay".to_owned(),
                enabled: true,
                priority: 50,
                hook_point: HookPoint::DlTypedS1ap,
                matcher: FaultMatcher {
                    imsi: Some("001010000000001".to_owned()),
                    nas_msg_type: Some(0x52),
                    nth_hit: Some(HitRange::new(1, Some(1))),
                    ..Default::default()
                },
                actions: vec![
                    FaultAction::AuthBadMac,
                    FaultAction::DelayMs { min: 40, max: 40 },
                ],
            })
            .expect("valid mixed rule");

        let ctx = FaultContext::new()
            .with_imsi("001010000000001")
            .with_nas_msg_type(0x52);

        // Call 1: check_crypto_flags peeks hit #1 without incrementing, then evaluate_typed_s1ap
        // applies DelayMs + AuthBadMac and performs the single authoritative increment.
        let f1 = engine.check_crypto_flags(&ctx);
        assert!(f1.auth_bad_mac);
        assert_eq!(f1.applied_rules, vec!["mixed-auth-delay"]);

        let e1 = engine
            .evaluate_typed_s1ap(HookPoint::DlTypedS1ap, &ctx, sample_s1_setup_response())
            .expect("eval 1");
        assert!(e1.auth_bad_mac);
        assert_eq!(e1.delay_ms, 40);
        assert_eq!(e1.applied_rules, vec!["mixed-auth-delay"]);

        let st1 = engine.get_rule("mixed-auth-delay").expect("rule exists");
        assert_eq!(st1.total_matches, 1);
        assert_eq!(st1.applied_hits, 1);

        // Call 2: nth_hit(1..=1) exhausted -> BOTH crypto flag and delay are skipped!
        let f2 = engine.check_crypto_flags(&ctx);
        assert!(!f2.auth_bad_mac);
        assert!(f2.applied_rules.is_empty());

        let e2 = engine
            .evaluate_typed_s1ap(HookPoint::DlTypedS1ap, &ctx, sample_s1_setup_response())
            .expect("eval 2");
        assert!(!e2.auth_bad_mac);
        assert_eq!(e2.delay_ms, 0);
        assert!(e2.applied_rules.is_empty());

        let st2 = engine.get_rule("mixed-auth-delay").expect("rule exists");
        assert_eq!(st2.total_matches, 2);
        assert_eq!(st2.applied_hits, 1);
    }
}

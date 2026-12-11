"""Fault injection suite: AuthBadMac, DelayMs, Drop, S1AP Cause override, and SCTP Abort recovery."""

from __future__ import annotations

import time
from typing import Any

import pytest

from framework import FaultMatcher, FaultRule, HitRange, MmeClient, UeController


@pytest.mark.fault
def test_fault_auth_bad_mac_and_retry_recovery(
    mme: MmeClient,
    ue: UeController,
    pcap_session: Any,
) -> None:
    """Inject AuthBadMac on hit #1 of AuthenticationRequest and verify MAC failure + recovery."""
    imsi = ue.imsi
    rule = FaultRule(
        id="test-auth-bad-mac-once",
        enabled=True,
        priority=100,
        hook_point="dl_typed_s1ap",
        matcher=FaultMatcher(
            imsi=imsi,
            nas_msg_type=0x52,  # Authentication Request
            nth_hit=HitRange(**{"from": 1, "to": 1}),
        ),
        actions=[{"type": "auth_bad_mac"}],
    )
    mme.upsert_fault(rule)

    ue.enable_airplane_mode()
    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        auth_fail = events.wait_for_nas("AuthenticationFailure", timeout=15.0)
        assert auth_fail.summary is not None

        # Second attach attempt should pass because nth_hit was 1..=1
        ue.enable_airplane_mode()
        ue.disable_airplane_mode()
        events.wait_for_nas("AttachComplete", timeout=20.0)


@pytest.mark.fault
def test_fault_delay_initial_context_setup(
    mme: MmeClient,
    ue: UeController,
    pcap_session: Any,
) -> None:
    """Inject 1500 ms delay on InitialContextSetupRequest and verify eNodeB tolerates latency."""
    imsi = ue.imsi
    rule = FaultRule(
        id="test-delay-ics-1500ms",
        enabled=True,
        priority=90,
        hook_point="dl_typed_s1ap",
        matcher=FaultMatcher(
            imsi=imsi,
            s1ap_procedure_code=9,  # id-InitialContextSetup
            s1ap_pdu_choice="initiating",
            nth_hit=HitRange(**{"from": 1, "to": 1}),
        ),
        actions=[{"type": "delay_ms", "min": 1500, "max": 1500}],
    )
    mme.upsert_fault(rule)

    ue.enable_airplane_mode()
    t0 = time.monotonic()
    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        events.wait_for_s1ap("InitialContextSetupResponse", timeout=20.0)
        events.wait_for_nas("AttachComplete", timeout=15.0)
    elapsed = time.monotonic() - t0
    assert elapsed >= 1.4, f"Expected >= 1.4s attach time with 1500ms fault delay, got {elapsed:.2f}s"


@pytest.mark.fault
def test_fault_drop_paging_once_and_recover(
    mme: MmeClient,
    ue: UeController,
    pcap_session: Any,
) -> None:
    """Drop the first S1AP Paging PDU and verify the second Paging attempt wakes the idle UE."""
    imsi = ue.imsi
    ue.enable_airplane_mode()
    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        events.wait_for_nas("AttachComplete", timeout=20.0)
        mme.release_context(imsi)
        events.wait_for_s1ap("UEContextReleaseComplete", timeout=15.0)

    rule = FaultRule(
        id="test-drop-paging-once",
        enabled=True,
        priority=90,
        hook_point="dl_typed_s1ap",
        matcher=FaultMatcher(
            s1ap_procedure_code=10,  # id-Paging
            nth_hit=HitRange(**{"from": 1, "to": 1}),
        ),
        actions=[{"type": "drop"}],
    )
    mme.upsert_fault(rule)

    with mme.capture_events(imsi=imsi) as events:
        mme.trigger_paging(imsi)  # Dropped by fault rule hit #1
        mme.trigger_paging(imsi)  # Passes through on hit #2
        events.wait_for_nas("ServiceRequest", timeout=15.0)
        events.wait_for_s1ap("InitialContextSetupResponse", timeout=15.0)


@pytest.mark.fault
def test_fault_override_ue_context_release_cause(
    mme: MmeClient,
    ue: UeController,
    pcap_session: Any,
) -> None:
    """Override UEContextReleaseCommand Cause IE via ReplaceS1apCause and verify fault hit."""
    imsi = ue.imsi
    ue.enable_airplane_mode()
    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        events.wait_for_nas("AttachComplete", timeout=20.0)

    rule = FaultRule(
        id="test-override-release-cause",
        enabled=True,
        priority=90,
        hook_point="dl_typed_s1ap",
        matcher=FaultMatcher(
            imsi=imsi,
            s1ap_procedure_code=23,  # id-UEContextRelease
            s1ap_pdu_choice="initiating",
        ),
        actions=[
            {
                "type": "replace_s1ap_cause",
                "cause": {"RadioNetwork": "RadioConnectionWithUeLost"},
            }
        ],
    )
    mme.upsert_fault(rule)

    with mme.capture_events(imsi=imsi) as events:
        mme.release_context(imsi)
        rel_evt = events.wait_for_s1ap("UEContextReleaseCommand", timeout=10.0)
        events.wait_for_s1ap("UEContextReleaseComplete", timeout=15.0)

    assert "test-override-release-cause" in rel_evt.fault_applied


@pytest.mark.fault
def test_fault_sctp_abort_enb_auto_recovery(
    mme: MmeClient,
    pcap_session: Any,
) -> None:
    """Force SCTP ABORT toward the eNodeB and verify automatic S1Setup re-establishment."""
    enbs = mme.list_enbs()
    assert enbs, "At least one eNodeB must be connected before testing SCTP ABORT recovery"
    enb_id = enbs[0].enb_id

    with mme.capture_events() as events:
        mme.disconnect_enb(enb_id, mode="abort")
        events.wait_for_s1ap("S1SetupRequest", timeout=30.0)
        events.wait_for_s1ap("S1SetupResponse", timeout=15.0)

    recovered = [e for e in mme.list_enbs() if e.enb_id == enb_id and e.state.lower() == "operational"]
    assert recovered, f"eNB {enb_id} did not return to operational state after SCTP ABORT"

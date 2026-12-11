"""4G Signaling suite: UE Context Release, Paging, Service Request, TAU, Dedicated Bearer, and Reset."""

from __future__ import annotations

from typing import Any

import pytest

from framework import MmeClient, UeController


def _ensure_ue_attached(mme: MmeClient, ue: UeController) -> None:
    imsi = ue.imsi
    ue.enable_airplane_mode()
    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        events.wait_for_s1ap("InitialContextSetupResponse", timeout=20.0)
        events.wait_for_nas("AttachComplete", timeout=15.0)


@pytest.mark.signaling
def test_context_release_paging_and_service_request(
    mme: MmeClient,
    ue: UeController,
    pcap_session: Any,
) -> None:
    """Verify ECM-CONNECTED -> ECM-IDLE release, S1AP Paging, and UE Service Request recovery."""
    imsi = ue.imsi
    _ensure_ue_attached(mme, ue)

    with mme.capture_events(imsi=imsi) as events:
        mme.release_context(imsi, cause={"RadioNetwork": "user-inactivity"})
        events.wait_for_s1ap("UEContextReleaseCommand", timeout=10.0)
        events.wait_for_s1ap("UEContextReleaseComplete", timeout=15.0)

    idle_ctx = mme.get_ue(imsi)
    assert idle_ctx.emm_state.lower() in ("registered_idle", "registeredidle")

    with mme.capture_events(imsi=imsi) as events:
        mme.trigger_paging(imsi)
        events.wait_for_s1ap("Paging", timeout=10.0)
        events.wait_for_nas("ServiceRequest", timeout=15.0)
        events.wait_for_s1ap("InitialContextSetupResponse", timeout=15.0)

    connected_ctx = mme.get_ue(imsi)
    assert connected_ctx.emm_state.lower() in ("registered_connected", "registeredconnected")


@pytest.mark.signaling
def test_tracking_area_update_procedure(
    mme: MmeClient,
    ue: UeController,
    pcap_session: Any,
) -> None:
    """Verify Tracking Area Update (TAU Request -> TAU Accept) signaling flow."""
    imsi = ue.imsi
    _ensure_ue_attached(mme, ue)

    with mme.capture_events(imsi=imsi) as events:
        mme.release_context(imsi)
        events.wait_for_s1ap("UEContextReleaseComplete", timeout=15.0)
        events.wait_for_nas("TrackingAreaUpdateRequest", timeout=30.0)
        events.wait_for_nas("TrackingAreaUpdateAccept", timeout=15.0)


@pytest.mark.signaling
def test_dedicated_bearer_setup_and_release(
    mme: MmeClient,
    ue: UeController,
    pcap_session: Any,
) -> None:
    """Verify MME-initiated QCI-1 dedicated EPS bearer setup and subsequent release."""
    imsi = ue.imsi
    _ensure_ue_attached(mme, ue)

    with mme.capture_events(imsi=imsi) as events:
        resp = mme.create_dedicated_bearer(
            imsi,
            qci=1,
            arp=1,
            gbr_dl=64_000,
            gbr_ul=64_000,
            mbr_dl=128_000,
            mbr_ul=128_000,
        )
        events.wait_for_s1ap("E-RABSetupRequest", timeout=10.0)
        events.wait_for_s1ap("E-RABSetupResponse", timeout=15.0)
        events.wait_for_nas("ActivateDedicatedEPSBearerContextAccept", timeout=15.0)

    dedicated_ebi = int(resp.get("ebi", 6))
    with mme.capture_events(imsi=imsi) as events:
        mme.release_bearer(imsi, dedicated_ebi)
        events.wait_for_s1ap("E-RABReleaseCommand", timeout=10.0)
        events.wait_for_s1ap("E-RABReleaseResponse", timeout=15.0)


@pytest.mark.signaling
def test_s1ap_enb_reset_and_ue_reattach(
    mme: MmeClient,
    ue: UeController,
    pcap_session: Any,
) -> None:
    """Verify S1AP Reset / ResetAcknowledge clears stale UE contexts and allows clean re-attach."""
    imsi = ue.imsi
    _ensure_ue_attached(mme, ue)
    enbs = mme.list_enbs()
    assert enbs, "At least one eNB must be connected to test S1AP Reset"
    enb_id = enbs[0].enb_id

    with mme.capture_events() as events:
        mme.reset_enb(enb_id)
        events.wait_for_s1ap("Reset", timeout=10.0)
        events.wait_for_s1ap("ResetAcknowledge", timeout=15.0)

    _ensure_ue_attached(mme, ue)
    ue_ctx = mme.get_ue(imsi)
    assert ue_ctx.emm_state.lower() in ("registered_connected", "registeredconnected")

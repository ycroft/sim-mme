"""Mobility suite: X2 Handover PathSwitchRequest and S1 Handover validation."""

from __future__ import annotations

from typing import Any

import pytest

from framework import MmeClient, TrafficExpectations, TrafficValidator, UeController


@pytest.mark.mobility
def test_x2_handover_path_switch_request(
    mme: MmeClient,
    ue: UeController,
    traffic_validator: TrafficValidator,
    env_config: dict[str, Any],
    pcap_session: Any,
) -> None:
    """Verify X2 Handover PathSwitchRequest -> PathSwitchRequestAcknowledge with GTP-U continuity."""
    enbs = mme.list_enbs()
    if len(enbs) < 2:
        pytest.skip(f"X2 handover requires >= 2 connected eNodeBs (currently {len(enbs)})")

    imsi = ue.imsi
    traffic_cfg = env_config.get("traffic", {})
    ue.enable_airplane_mode()

    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        events.wait_for_s1ap("InitialContextSetupResponse", timeout=20.0)
        events.wait_for_nas("AttachComplete", timeout=15.0)

        source_enb_id = mme.get_ue(imsi).enb_id
        flow = mme.start_traffic_flow(
            imsi=imsi,
            ebi=5,
            rate_mbps=float(traffic_cfg.get("smoke_dl_mbps", 20.0)),
            payload_size=int(traffic_cfg.get("payload_size", 1360)),
        )
        try:
            events.wait_for_s1ap("PathSwitchRequest", timeout=30.0)
            events.wait_for_s1ap("PathSwitchRequestAcknowledge", timeout=10.0)
            stats = mme.sample_traffic_stats(flow.flow_id, duration_sec=5.0)
        finally:
            mme.stop_traffic_flow(flow.flow_id)

    target_enb_id = mme.get_ue(imsi).enb_id
    assert target_enb_id != source_enb_id, (
        f"Expected UE to move off source eNB {source_enb_id}, still on {target_enb_id}"
    )
    traffic_validator.assert_stats(
        stats,
        expectations=TrafficExpectations(
            max_loss_ratio=float(traffic_cfg.get("max_loss_ratio", 0.02)),
            min_tunnel_switches=1,
        ),
    )


@pytest.mark.mobility
def test_s1_handover_preparation_and_notify(
    mme: MmeClient,
    ue: UeController,
    pcap_session: Any,
) -> None:
    """Verify S1-based Handover signaling sequence (HandoverRequired -> HandoverNotify)."""
    enbs = mme.list_enbs()
    if len(enbs) < 2:
        pytest.skip(f"S1 handover requires >= 2 connected eNodeBs (currently {len(enbs)})")

    imsi = ue.imsi
    ue.enable_airplane_mode()
    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        events.wait_for_nas("AttachComplete", timeout=20.0)

        events.wait_for_s1ap("HandoverRequired", timeout=30.0)
        events.wait_for_s1ap("HandoverRequestAcknowledge", timeout=15.0)
        events.wait_for_s1ap("HandoverCommand", timeout=10.0)
        events.wait_for_s1ap("HandoverNotify", timeout=20.0)

    ue_ctx = mme.get_ue(imsi)
    assert ue_ctx.emm_state.lower() in ("registered_connected", "registeredconnected")

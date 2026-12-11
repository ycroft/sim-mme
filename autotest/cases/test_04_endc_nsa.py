"""5G NSA EN-DC Option 3x suite: SCG addition live hot-switch and RestrictDCNR enforcement."""

from __future__ import annotations

from typing import Any

import pytest

from framework import EventTimeoutError, MmeClient, TrafficValidator, UeController


@pytest.mark.endc
@pytest.mark.throughput
def test_endc_option3x_scg_addition_with_dl_traffic(
    mme: MmeClient,
    ue: UeController,
    traffic_validator: TrafficValidator,
    env_config: dict[str, Any],
    pcap_session: Any,
) -> None:
    """Verify EN-DC Option 3x E-RABModificationIndication hot switch under live DL GTP-U traffic."""
    imsi = ue.imsi
    traffic_cfg = env_config.get("traffic", {})
    dl_rate_mbps = float(traffic_cfg.get("endc_dl_mbps", 800.0))
    min_dl_mbps = float(traffic_cfg.get("endc_min_dl_mbps", 720.0))
    duration_sec = float(traffic_cfg.get("endc_duration_sec", 15.0))

    # 1. Ensure local HSS permits EN-DC with sufficient UE-AMBR
    mme.update_subscriber(imsi, allow_endc=True, ue_ambr_dl=2_000_000_000)

    # 2. Attach UE and verify initial LTE registration
    ue.enable_airplane_mode()
    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        events.wait_for_s1ap("InitialContextSetupResponse", timeout=20.0)
        events.wait_for_nas("AttachComplete", timeout=15.0)

        # 3. Start high-rate DL traffic to trigger MeNB -> SgNB split/SCG addition
        flow = mme.start_traffic_flow(
            imsi=imsi,
            ebi=5,
            rate_mbps=dl_rate_mbps,
            payload_size=int(traffic_cfg.get("payload_size", 1360)),
        )
        try:
            # 4. Wait for E-RABModificationIndication & Confirm (EN-DC Option 3x S1-U switch)
            mod_evt = events.wait_for_s1ap("E-RABModificationIndication", timeout=20.0)
            assert mod_evt["summary"] is not None
            events.wait_for_s1ap("E-RABModificationConfirm", timeout=10.0)

            # 5. Sample steady-state DL throughput after SgNB switch
            stats = mme.sample_traffic_stats(flow.flow_id, duration_sec=duration_sec)
        finally:
            mme.stop_traffic_flow(flow.flow_id)

    traffic_validator.assert_endc_hot_switch(
        stats,
        min_dl_mbps=min_dl_mbps,
        max_loss_ratio=float(traffic_cfg.get("max_loss_ratio", 0.01)),
        max_rtt_ms=float(traffic_cfg.get("max_rtt_ms", 50.0)),
        min_tunnel_switches=1,
    )

    ue_ctx = mme.get_ue(imsi)
    assert any(b.is_endc_sgnb for b in ue_ctx.bearers), (
        f"Expected at least one bearer switched to SgNB, got bearers={ue_ctx.bearers}"
    )


@pytest.mark.endc
def test_endc_restrict_dcnr_blocks_scg_addition(
    mme: MmeClient,
    ue: UeController,
    env_config: dict[str, Any],
    pcap_session: Any,
) -> None:
    """Verify setting allow_endc=False enforces RestrictDCNR and prevents SgNB SCG addition."""
    imsi = ue.imsi
    traffic_cfg = env_config.get("traffic", {})

    mme.update_subscriber(imsi, allow_endc=False)
    try:
        ue.enable_airplane_mode()
        with mme.capture_events(imsi=imsi) as events:
            ue.disable_airplane_mode()
            events.wait_for_s1ap("InitialContextSetupResponse", timeout=20.0)
            events.wait_for_nas("AttachComplete", timeout=15.0)

            flow = mme.start_traffic_flow(
                imsi=imsi,
                ebi=5,
                rate_mbps=float(traffic_cfg.get("smoke_dl_mbps", 20.0)),
                payload_size=int(traffic_cfg.get("payload_size", 1360)),
            )
            try:
                with pytest.raises(EventTimeoutError):
                    events.wait_for_s1ap("E-RABModificationIndication", timeout=8.0)
            finally:
                stats = mme.stop_traffic_flow(flow.flow_id)

        assert stats.tunnel_switch_count == 0
        ue_ctx = mme.get_ue(imsi)
        assert not any(b.is_endc_sgnb for b in ue_ctx.bearers)
    finally:
        # Restore EN-DC permission for subsequent suites
        mme.update_subscriber(imsi, allow_endc=True)

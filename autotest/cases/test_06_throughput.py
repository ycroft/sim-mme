"""Throughput suite: CBR, Burst dynamic rate adjustment, and multi-QCI concurrent GTP-U flows."""

from __future__ import annotations

from typing import Any

import pytest

from framework import MmeClient, TrafficExpectations, TrafficValidator, UeController


def _attach_ue(mme: MmeClient, ue: UeController) -> None:
    imsi = ue.imsi
    ue.enable_airplane_mode()
    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        events.wait_for_s1ap("InitialContextSetupResponse", timeout=20.0)
        events.wait_for_nas("AttachComplete", timeout=15.0)


@pytest.mark.throughput
def test_cbr_throughput_kpi_validation(
    mme: MmeClient,
    ue: UeController,
    traffic_validator: TrafficValidator,
    env_config: dict[str, Any],
    pcap_session: Any,
) -> None:
    """Validate sustained Constant-Bit-Rate (CBR) GTP-U DL throughput, loss, and RTT."""
    traffic_cfg = env_config.get("traffic", {})
    target_mbps = float(traffic_cfg.get("throughput_cbr_mbps", 200.0))
    duration_sec = float(traffic_cfg.get("throughput_duration_sec", 10.0))

    _attach_ue(mme, ue)
    stats = traffic_validator.run_and_validate(
        mme,
        imsi=ue.imsi,
        ebi=5,
        duration_sec=duration_sec,
        rate_mbps=target_mbps,
        payload_size=int(traffic_cfg.get("payload_size", 1360)),
        expectations=TrafficExpectations(
            min_dl_mbps=target_mbps * 0.85,
            max_loss_ratio=float(traffic_cfg.get("max_loss_ratio", 0.01)),
            max_rtt_ms=float(traffic_cfg.get("max_rtt_ms", 50.0)),
        ),
    )
    assert stats.tx_bytes > 0


@pytest.mark.throughput
def test_burst_traffic_and_runtime_rate_change(
    mme: MmeClient,
    ue: UeController,
    traffic_validator: TrafficValidator,
    env_config: dict[str, Any],
    pcap_session: Any,
) -> None:
    """Validate Burst traffic profile and live PATCH /api/v1/traffic/flows/{id} rate adjustment."""
    traffic_cfg = env_config.get("traffic", {})
    _attach_ue(mme, ue)

    flow = mme.start_traffic_flow(
        imsi=ue.imsi,
        ebi=5,
        rate_mode={"Burst": {"peak_bps": 200_000_000, "on_ms": 200, "off_ms": 100}},
        payload_size=int(traffic_cfg.get("payload_size", 1360)),
    )
    try:
        mme.sample_traffic_stats(flow.flow_id, duration_sec=3.0)
        mme.update_traffic_flow(flow.flow_id, rate_mbps=100.0)
        stats = mme.sample_traffic_stats(flow.flow_id, duration_sec=4.0)
    finally:
        mme.stop_traffic_flow(flow.flow_id)

    traffic_validator.assert_stats(
        stats,
        expectations=TrafficExpectations(
            min_dl_mbps=50.0,
            max_loss_ratio=float(traffic_cfg.get("max_loss_ratio", 0.02)),
            max_rtt_ms=float(traffic_cfg.get("max_rtt_ms", 60.0)),
        ),
    )


@pytest.mark.throughput
def test_multi_qci_bearer_concurrent_traffic(
    mme: MmeClient,
    ue: UeController,
    traffic_validator: TrafficValidator,
    env_config: dict[str, Any],
    pcap_session: Any,
) -> None:
    """Validate concurrent GTP-U flows across default QCI-9 (EBI 5) and dedicated QCI-1 (EBI 6)."""
    imsi = ue.imsi
    traffic_cfg = env_config.get("traffic", {})
    _attach_ue(mme, ue)

    with mme.capture_events(imsi=imsi) as events:
        bearer_resp = mme.create_dedicated_bearer(
            imsi,
            qci=1,
            arp=1,
            gbr_dl=1_000_000,
            gbr_ul=1_000_000,
            mbr_dl=5_000_000,
            mbr_ul=5_000_000,
        )
        events.wait_for_s1ap("E-RABSetupResponse", timeout=15.0)

    qci1_ebi = int(bearer_resp.get("ebi", 6))
    flow_qci9 = mme.start_traffic_flow(imsi=imsi, ebi=5, rate_mbps=50.0)
    flow_qci1 = mme.start_traffic_flow(imsi=imsi, ebi=qci1_ebi, rate_mbps=1.0, payload_size=200)
    try:
        stats_qci9 = mme.sample_traffic_stats(flow_qci9.flow_id, duration_sec=4.0)
        stats_qci1 = mme.sample_traffic_stats(flow_qci1.flow_id, duration_sec=1.0)
    finally:
        mme.stop_traffic_flow(flow_qci1.flow_id)
        mme.stop_traffic_flow(flow_qci9.flow_id)

    traffic_validator.assert_stats(
        stats_qci1,
        expectations=TrafficExpectations(
            min_dl_mbps=0.5,
            max_loss_ratio=0.01,
            max_rtt_ms=float(traffic_cfg.get("max_rtt_ms", 40.0)),
        ),
    )
    traffic_validator.assert_stats(
        stats_qci9,
        expectations=TrafficExpectations(
            min_dl_mbps=20.0,
            max_loss_ratio=0.03,
        ),
    )

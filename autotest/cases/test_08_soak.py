"""Soak stability suite: configurable repeated attach, GTP-U traffic, and release cycles."""

from __future__ import annotations

import time
from typing import Any

import pytest

from framework import MmeClient, TrafficExpectations, TrafficValidator, UeController


@pytest.mark.soak
def test_repeated_attach_traffic_release_soak(
    mme: MmeClient,
    ue: UeController,
    traffic_validator: TrafficValidator,
    env_config: dict[str, Any],
    pcap_session: Any,
) -> None:
    """Run N configurable attach -> GTP-U traffic -> release cycles verifying zero drift/leaks."""
    soak_cfg = env_config.get("soak", {})
    traffic_cfg = env_config.get("traffic", {})
    cycles = max(1, int(soak_cfg.get("cycles", 5)))
    traffic_duration_sec = float(soak_cfg.get("traffic_duration_sec", 3.0))
    pause_sec = float(soak_cfg.get("pause_between_cycles_sec", 1.0))
    smoke_rate_mbps = float(traffic_cfg.get("smoke_dl_mbps", 10.0))
    imsi = ue.imsi

    for cycle in range(1, cycles + 1):
        ue.enable_airplane_mode()
        with mme.capture_events(imsi=imsi) as events:
            ue.disable_airplane_mode()
            events.wait_for_s1ap("InitialContextSetupResponse", timeout=20.0)
            events.wait_for_nas("AttachComplete", timeout=15.0)

        stats = traffic_validator.run_and_validate(
            mme,
            imsi=imsi,
            ebi=5,
            duration_sec=traffic_duration_sec,
            rate_mbps=smoke_rate_mbps,
            payload_size=int(traffic_cfg.get("payload_size", 1360)),
            expectations=TrafficExpectations(
                min_dl_mbps=smoke_rate_mbps * 0.75,
                max_loss_ratio=float(traffic_cfg.get("max_loss_ratio", 0.02)),
                max_rtt_ms=float(traffic_cfg.get("max_rtt_ms", 60.0)),
            ),
        )
        assert stats.tx_packets > 0, f"Cycle {cycle}/{cycles}: expected non-zero TX packets"

        with mme.capture_events(imsi=imsi) as events:
            mme.release_context(imsi)
            events.wait_for_s1ap("UEContextReleaseComplete", timeout=15.0)

        if pause_sec > 0 and cycle < cycles:
            time.sleep(pause_sec)

    active_flows = [f for f in mme.list_traffic_flows() if f.active is True]
    assert not active_flows, f"Residual active traffic flows after soak test: {active_flows}"

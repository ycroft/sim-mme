"""Smoke suite: MME health, S1 eNodeB association, single-UE 4G attach, and basic GTP-U traffic."""

from __future__ import annotations

from typing import Any

import pytest

from framework import MmeClient, TrafficExpectations, TrafficValidator, UeController


@pytest.mark.smoke
def test_mme_health_and_s1_enb_connected(
    mme: MmeClient,
    env_config: dict[str, Any],
    pcap_session: Any,
) -> None:
    """Verify MME control API is healthy and at least one eNodeB is operational over S1-MME."""
    health = mme.health()
    assert health.status.lower() in ("ok", "healthy", "ready")

    enbs = mme.list_enbs()
    expected_min = int(env_config.get("enb", {}).get("expected_min_enbs", 1))
    operational = [e for e in enbs if e.state.lower() in ("operational", "connected")]
    assert len(operational) >= expected_min, (
        f"Expected >= {expected_min} operational eNB(s), found {len(operational)} ({enbs})"
    )


@pytest.mark.smoke
def test_single_ue_attach_and_basic_gtpu_traffic(
    mme: MmeClient,
    ue: UeController,
    traffic_validator: TrafficValidator,
    env_config: dict[str, Any],
    pcap_session: Any,
) -> None:
    """Verify single UE 4G EPS Attach + basic downlink UDP GTP-U traffic continuity."""
    imsi = ue.imsi
    ue_cfg = env_config.get("ue", {})
    traffic_cfg = env_config.get("traffic", {})

    mme.upsert_subscriber(
        imsi,
        {
            "auth_algo": "milenage",
            "k": ue_cfg.get("key_k", "465b5ce8b199b49faa5f0a2ee238a6bc"),
            "opc": ue_cfg.get("opc", "cd63cb71954a9f4e48a5994e37a02baf"),
            "amf": ue_cfg.get("amf", "8000"),
            "apn": env_config.get("plmn", {}).get("apn", "internet"),
            "default_qci": int(ue_cfg.get("default_qci", 9)),
            "ue_ambr_dl": int(ue_cfg.get("ue_ambr_dl", 2_000_000_000)),
            "ue_ambr_ul": int(ue_cfg.get("ue_ambr_ul", 500_000_000)),
            "allow_endc": bool(ue_cfg.get("allow_endc", True)),
        },
    )

    ue.enable_airplane_mode()
    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        events.wait_for_s1ap("InitialContextSetupResponse", timeout=20.0)
        events.wait_for_nas("AttachComplete", timeout=15.0)

    assert ue.wait_registered(timeout=15.0), f"UE {imsi} failed to reach registered state"
    ue_ctx = mme.get_ue(imsi)
    assert ue_ctx.emm_state.lower() in ("registered_connected", "registeredconnected")
    assert ue_ctx.ue_ip is not None

    rate_mbps = float(traffic_cfg.get("smoke_dl_mbps", 10.0))
    duration_sec = float(traffic_cfg.get("smoke_duration_sec", 5.0))
    stats = traffic_validator.run_and_validate(
        mme,
        imsi=imsi,
        ebi=5,
        duration_sec=duration_sec,
        rate_mbps=rate_mbps,
        payload_size=int(traffic_cfg.get("payload_size", 1360)),
        expectations=TrafficExpectations(
            min_dl_mbps=rate_mbps * 0.8,
            max_loss_ratio=float(traffic_cfg.get("max_loss_ratio", 0.01)),
            max_rtt_ms=float(traffic_cfg.get("max_rtt_ms", 50.0)),
        ),
    )
    assert stats.tx_packets > 0

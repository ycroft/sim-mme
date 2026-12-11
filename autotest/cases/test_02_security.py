"""Security suite: EEA0..3 x EIA0..3 algorithm matrix and EPS AKA SQN resynchronization."""

from __future__ import annotations

from typing import Any

import pytest

from framework import MmeClient, UeController

EEA_ALGORITHMS = ["EEA0", "EEA1", "EEA2", "EEA3"]
EIA_ALGORITHMS = ["EIA0", "EIA1", "EIA2", "EIA3"]


@pytest.mark.security
@pytest.mark.parametrize("eea", EEA_ALGORITHMS)
@pytest.mark.parametrize("eia", EIA_ALGORITHMS)
def test_eps_security_algorithm_matrix(
    eea: str,
    eia: str,
    mme: MmeClient,
    ue: UeController,
    pcap_session: Any,
) -> None:
    """Iterate EEA0..3 x EIA0..3 security algorithm selection via PATCH /api/v1/config/security."""
    imsi = ue.imsi
    mme.update_security(ciphering_order=[eea], integrity_order=[eia])

    ue.enable_airplane_mode()
    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        events.wait_for_nas("SecurityModeCommand", timeout=15.0)
        events.wait_for_nas("SecurityModeComplete", timeout=15.0)
        events.wait_for_nas("AttachComplete", timeout=15.0)

    ue_ctx = mme.get_ue(imsi)
    assert ue_ctx.ciphering_algo is not None
    assert ue_ctx.ciphering_algo.upper() == eea
    assert ue_ctx.integrity_algo is not None
    assert ue_ctx.integrity_algo.upper() == eia


@pytest.mark.security
def test_eps_aka_sqn_resynchronization(
    mme: MmeClient,
    ue: UeController,
    env_config: dict[str, Any],
    pcap_session: Any,
) -> None:
    """Verify MME handles AUTS SQN resynchronization (EMM cause #21 Synch failure) cleanly."""
    imsi = ue.imsi
    ue_cfg = env_config.get("ue", {})

    # Rewind local HSS SQN to 0 so the USIM triggers Synch Failure (AUTS) on next attach
    mme.upsert_subscriber(
        imsi,
        {
            "auth_algo": "milenage",
            "k": ue_cfg.get("key_k", "465b5ce8b199b49faa5f0a2ee238a6bc"),
            "opc": ue_cfg.get("opc", "cd63cb71954a9f4e48a5994e37a02baf"),
            "amf": ue_cfg.get("amf", "8000"),
            "sqn": 0,
            "apn": env_config.get("plmn", {}).get("apn", "internet"),
        },
    )

    ue.enable_airplane_mode()
    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        auth_fail = events.wait_for_nas("AuthenticationFailure", timeout=15.0)
        assert auth_fail.summary is not None
        events.wait_for_nas("AuthenticationResponse", timeout=15.0)
        events.wait_for_nas("AttachComplete", timeout=15.0)

    ue_ctx = mme.get_ue(imsi)
    assert ue_ctx.emm_state.lower() in ("registered_connected", "registeredconnected")

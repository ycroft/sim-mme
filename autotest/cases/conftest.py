"""Shared pytest CLI options, session/function fixtures, cleanup, and failure artifact hooks."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterator, Optional

import pytest
import yaml

from framework import (
    ArtifactCollector,
    MmeClient,
    PcapSession,
    TrafficValidator,
    UeController,
    create_ue_controller,
)

AUTOTEST_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ENV_CONFIG = AUTOTEST_ROOT / "config" / "lab_env.yaml"


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register Layer 2 lab test CLI overrides."""
    group = parser.getgroup("mme-autotest", "mme-simulator real-eNodeB lab options")
    group.addoption(
        "--env-config",
        action="store",
        default=str(DEFAULT_ENV_CONFIG),
        help="Path to lab environment YAML config (default: autotest/config/lab_env.yaml).",
    )
    group.addoption(
        "--mme-url",
        action="store",
        default=None,
        help="Override MME Control REST API base URL (e.g. http://127.0.0.1:8080).",
    )
    group.addoption(
        "--ue-driver",
        action="store",
        default=None,
        choices=["mock", "adb", "at"],
        help="Override UE controller driver ('mock', 'adb', or 'at').",
    )
    group.addoption(
        "--soak-cycles",
        action="store",
        type=int,
        default=None,
        help="Override soak test iteration count from lab_env.yaml.",
    )
    group.addoption(
        "--always-collect-artifacts",
        action="store_true",
        default=False,
        help="Always archive PCAPNG, signaling events, and UE snapshot even when tests pass.",
    )


@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[Any]) -> Iterator[None]:
    """Attach phase test reports (`rep_setup`, `rep_call`, `rep_teardown`) to `item`."""
    outcome = yield
    report = outcome.get_result()
    setattr(item, f"rep_{report.when}", report)


def _load_env_yaml(raw_path: str) -> dict[str, Any]:
    path = Path(raw_path)
    if not path.is_absolute() and not path.exists():
        candidate = AUTOTEST_ROOT / path
        if candidate.exists():
            path = candidate
    if not path.exists():
        raise FileNotFoundError(f"Lab environment config not found: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Invalid YAML root in {path}: expected mapping")
    return data


@pytest.fixture(scope="session")
def env_config(request: pytest.FixtureRequest) -> dict[str, Any]:
    """Loaded laboratory environment configuration with CLI overrides applied."""
    cfg = _load_env_yaml(str(request.config.getoption("--env-config")))
    mme_cfg = cfg.setdefault("mme", {})
    ue_cfg = cfg.setdefault("ue", {})
    soak_cfg = cfg.setdefault("soak", {})

    mme_url_override = request.config.getoption("--mme-url")
    if mme_url_override:
        mme_cfg["base_url"] = mme_url_override
        mme_cfg["ws_url"] = None  # Derive automatically from overridden base_url

    ue_driver_override = request.config.getoption("--ue-driver")
    if ue_driver_override:
        ue_cfg["driver"] = ue_driver_override

    soak_override = request.config.getoption("--soak-cycles")
    if soak_override is not None:
        soak_cfg["cycles"] = soak_override

    return cfg


@pytest.fixture(scope="session")
def mme(env_config: dict[str, Any]) -> Iterator[MmeClient]:
    """Session-scoped `MmeClient` connected to the target mme-simulator control API."""
    mme_cfg = env_config.get("mme", {})
    client = MmeClient(
        base_url=str(mme_cfg.get("base_url", "http://127.0.0.1:8080")),
        ws_url=mme_cfg.get("ws_url"),
        api_token=mme_cfg.get("api_token"),
        timeout=float(mme_cfg.get("timeout_sec", 15.0)),
    )
    yield client
    client.close()


@pytest.fixture(scope="session")
def ue(env_config: dict[str, Any]) -> Iterator[UeController]:
    """Session-scoped `UeController` (`mock`, `adb`, or `at`)."""
    controller = create_ue_controller(env_config.get("ue", {}))
    yield controller
    controller.close()


@pytest.fixture(scope="session")
def traffic_validator() -> TrafficValidator:
    """Stateless `TrafficValidator` helper fixture."""
    return TrafficValidator()


@pytest.fixture(scope="session")
def artifact_collector(
    mme: MmeClient,
    env_config: dict[str, Any],
) -> ArtifactCollector:
    """Session-scoped `ArtifactCollector` configured from `lab_env.yaml`."""
    art_cfg = env_config.get("artifacts", {})
    return ArtifactCollector(
        mme,
        reports_dir=art_cfg.get("reports_dir", str(AUTOTEST_ROOT / "reports")),
        gtpu_pcap_mode=art_cfg.get("gtpu_pcap_mode", "control_only"),
        run_tshark_check=bool(art_cfg.get("run_tshark_check", True)),
    )


def _cleanup_mme_runtime(mme: MmeClient) -> None:
    """Best-effort isolation cleanup: clear fault rules and stop any active traffic flows."""
    try:
        mme.clear_faults()
    except Exception:
        pass
    try:
        for flow in mme.list_traffic_flows():
            if flow.active is not False:
                try:
                    mme.stop_traffic_flow(flow.flow_id)
                except Exception:
                    pass
    except Exception:
        pass


@pytest.fixture(scope="function")
def pcap_session(
    request: pytest.FixtureRequest,
    mme: MmeClient,
    ue: UeController,
    artifact_collector: ArtifactCollector,
) -> Iterator[Optional[PcapSession]]:
    """Per-test fixture: resets faults/flows, records PCAPNG, and archives artifacts on failure."""
    mme.reset_recorded_events()
    _cleanup_mme_runtime(mme)

    session: Optional[PcapSession] = None
    try:
        session = artifact_collector.start_session(request.node.nodeid)
    except Exception:
        # Allow unit tests or servers without PCAP support to degrade gracefully
        session = None

    yield session

    rep_setup = getattr(request.node, "rep_setup", None)
    rep_call = getattr(request.node, "rep_call", None)
    failed = bool((rep_setup and rep_setup.failed) or (rep_call and rep_call.failed))
    always_collect = bool(request.config.getoption("--always-collect-artifacts"))

    try:
        artifact_collector.stop_and_collect(
            request.node.nodeid,
            session,
            failed=failed,
            always_collect=always_collect,
            ue=ue,
        )
    finally:
        _cleanup_mme_runtime(mme)

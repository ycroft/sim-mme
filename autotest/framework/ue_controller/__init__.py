"""UE controller drivers and factory helper."""

from __future__ import annotations

from typing import Any, Mapping, Optional

from .adb_driver import AdbUeController
from .at_driver import AtModemUeController
from .base import UeController
from .mock_driver import MockUeController

__all__ = [
    "UeController",
    "AdbUeController",
    "AtModemUeController",
    "MockUeController",
    "create_ue_controller",
]


def create_ue_controller(
    ue_cfg: Mapping[str, Any],
    *,
    driver_override: Optional[str] = None,
) -> UeController:
    """Instantiate the configured `UeController` driver (`mock`, `adb`, or `at`)."""
    driver = (driver_override or ue_cfg.get("driver") or "mock").strip().lower()
    imsi = str(ue_cfg.get("imsi", "001010000000001"))

    if driver == "adb":
        adb_cfg = ue_cfg.get("adb") or {}
        return AdbUeController(
            imsi=imsi,
            serial=adb_cfg.get("serial"),
            adb_bin=str(adb_cfg.get("adb_bin", "adb")),
            interface_hint=str(adb_cfg.get("interface_hint", "rmnet")),
            command_timeout_sec=float(adb_cfg.get("command_timeout_sec", 15.0)),
        )
    if driver == "at":
        at_cfg = ue_cfg.get("at") or {}
        return AtModemUeController(
            imsi=imsi,
            port=str(at_cfg.get("port", "COM3")),
            baudrate=int(at_cfg.get("baudrate", 115200)),
            timeout_sec=float(at_cfg.get("timeout_sec", 5.0)),
        )
    if driver == "mock":
        mock_cfg = ue_cfg.get("mock") or {}
        return MockUeController(
            imsi=imsi,
            simulated_ip=str(mock_cfg.get("simulated_ip", "10.45.0.2")),
            attach_delay_sec=float(mock_cfg.get("attach_delay_sec", 0.05)),
            sim_enb_bin=mock_cfg.get("sim_enb_bin"),
            mme_s1ap_addr=str(mock_cfg.get("mme_s1ap_addr", "127.0.0.1:36412")),
        )
    raise ValueError(f"Unsupported UE driver '{driver}'. Expected one of: mock, adb, at.")

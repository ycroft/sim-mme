"""Virtual UE driver for CI dry-runs, unit tests, and optional `mme-sim sim-enb` execution."""

from __future__ import annotations

import subprocess
import time
from typing import Any, Callable, Optional

from .base import UeController


class MockUeController(UeController):
    """Virtual UE controller supporting programmable callbacks or `mme-sim sim-enb`."""

    def __init__(
        self,
        imsi: str,
        *,
        simulated_ip: str = "10.45.0.2",
        attach_delay_sec: float = 0.01,
        sim_enb_bin: Optional[str] = None,
        mme_s1ap_addr: str = "127.0.0.1:36412",
        on_enable_airplane: Optional[Callable[["MockUeController"], None]] = None,
        on_disable_airplane: Optional[Callable[["MockUeController"], None]] = None,
        on_query_registered: Optional[Callable[["MockUeController"], bool]] = None,
    ) -> None:
        super().__init__(imsi)
        self.simulated_ip = simulated_ip
        self.attach_delay_sec = attach_delay_sec
        self.sim_enb_bin = sim_enb_bin
        self.mme_s1ap_addr = mme_s1ap_addr

        self._on_enable_airplane = on_enable_airplane
        self._on_disable_airplane = on_disable_airplane
        self._on_query_registered = on_query_registered

        self.airplane_mode: bool = True
        self.registered: bool = False
        self.ip_address: Optional[str] = None
        self.endc_active: bool = False
        self.action_history: list[str] = []
        self._sim_proc: Optional[subprocess.Popen[str]] = None

    def enable_airplane_mode(self) -> None:
        """Simulate UE RF off / detach and terminate any running `mme-sim sim-enb` process."""
        self.action_history.append("enable_airplane_mode")
        self.airplane_mode = True
        self.registered = False
        self.ip_address = None
        self.endc_active = False
        self._stop_sim_enb()
        if self._on_enable_airplane is not None:
            self._on_enable_airplane(self)

    def disable_airplane_mode(self) -> None:
        """Simulate UE RF on / attach, optionally launching `mme-sim sim-enb`."""
        self.action_history.append("disable_airplane_mode")
        self.airplane_mode = False
        if self.sim_enb_bin:
            self._start_sim_enb()
        if self._on_disable_airplane is not None:
            self._on_disable_airplane(self)
        else:
            if self.attach_delay_sec > 0:
                time.sleep(self.attach_delay_sec)
            self.registered = True
            self.ip_address = self.simulated_ip

    def wait_registered(self, timeout: float = 30.0) -> bool:
        """Wait until the virtual UE reports registered state."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._on_query_registered is not None:
                if self._on_query_registered(self):
                    self.registered = True
                    self.ip_address = self.ip_address or self.simulated_ip
                    return True
            elif self.registered and not self.airplane_mode:
                return True
            time.sleep(0.05)
        return self.registered and not self.airplane_mode

    def get_ip(self) -> Optional[str]:
        """Return the simulated UE IPv4 address if registered."""
        return self.ip_address if self.registered else None

    def get_radio_snapshot(self) -> dict[str, Any]:
        """Return synthetic UE radio state for diagnostics and failure artifact dumps."""
        return {
            "driver": "mock",
            "imsi": self.imsi,
            "airplane_mode": self.airplane_mode,
            "registered": self.registered,
            "ip_address": self.ip_address,
            "endc_active": self.endc_active,
            "rsrp_dbm": -78 if self.registered else None,
            "sinr_db": 24.5 if self.registered else None,
            "actions": list(self.action_history),
        }

    def _start_sim_enb(self) -> None:
        self._stop_sim_enb()
        if not self.sim_enb_bin:
            return
        cmd = [
            self.sim_enb_bin,
            "sim-enb",
            "--mme",
            self.mme_s1ap_addr,
            "--ues",
            "1",
        ]
        self._sim_proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def _stop_sim_enb(self) -> None:
        if self._sim_proc is not None:
            try:
                if self._sim_proc.poll() is None:
                    self._sim_proc.terminate()
                    self._sim_proc.wait(timeout=3.0)
            except Exception:
                try:
                    self._sim_proc.kill()
                except Exception:
                    pass
            finally:
                self._sim_proc = None

    def close(self) -> None:
        self._stop_sim_enb()

"""Real Android handset UE controller backed by `adb`."""

from __future__ import annotations

import re
import subprocess
import time
from typing import Any, Callable, Optional, Sequence

from .base import UeController

CommandRunner = Callable[[Sequence[str], float], subprocess.CompletedProcess[str]]


def _default_cmd_runner(
    cmd: Sequence[str],
    timeout: float,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


class AdbUeController(UeController):
    """Controls a real Android LTE/5G-NSA test handset over USB/TCP ADB."""

    def __init__(
        self,
        imsi: str,
        *,
        serial: Optional[str] = None,
        adb_bin: str = "adb",
        interface_hint: str = "rmnet",
        command_timeout_sec: float = 15.0,
        cmd_runner: Optional[CommandRunner] = None,
    ) -> None:
        super().__init__(imsi)
        self.serial = serial
        self.adb_bin = adb_bin
        self.interface_hint = interface_hint
        self.command_timeout_sec = command_timeout_sec
        self._run = cmd_runner or _default_cmd_runner

    def _adb_cmd(self, *args: str) -> list[str]:
        cmd = [self.adb_bin]
        if self.serial:
            cmd.extend(["-s", self.serial])
        cmd.extend(args)
        return cmd

    def _shell(self, *args: str, check: bool = True) -> str:
        cmd = self._adb_cmd("shell", *args)
        proc = self._run(cmd, self.command_timeout_sec)
        if check and proc.returncode != 0:
            raise RuntimeError(
                f"ADB command failed (rc={proc.returncode}): {' '.join(cmd)} -> "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )
        return proc.stdout

    def enable_airplane_mode(self) -> None:
        """Enable airplane mode via `cmd connectivity airplane-mode enable`."""
        self._shell("cmd", "connectivity", "airplane-mode", "enable")

    def disable_airplane_mode(self) -> None:
        """Disable airplane mode via `cmd connectivity airplane-mode disable`."""
        self._shell("cmd", "connectivity", "airplane-mode", "disable")

    def get_radio_snapshot(self) -> dict[str, Any]:
        """Query `dumpsys telephony.registry` and parse LTE/EN-DC registration fields."""
        raw = self._shell("dumpsys", "telephony.registry", check=False)
        snapshot: dict[str, Any] = {
            "driver": "adb",
            "serial": self.serial,
            "imsi": self.imsi,
            "registered": False,
            "data_reg_state": None,
            "nr_state": None,
            "endc_available": None,
            "raw_excerpt": raw[:4000],
        }

        reg_match = re.search(r"mDataRegState=(\d+)", raw)
        if reg_match:
            state_code = int(reg_match.group(1))
            snapshot["data_reg_state"] = state_code
            snapshot["registered"] = state_code == 0  # Android ServiceState.STATE_IN_SERVICE
        elif "DATA_CONNECTED" in raw or "mDataConnectionState=2" in raw:
            snapshot["registered"] = True

        nr_match = re.search(r"nrState=([A-Z_]+)", raw)
        if nr_match:
            snapshot["nr_state"] = nr_match.group(1)

        endc_match = re.search(r"isEndcAvailable=(true|false)", raw, flags=re.IGNORECASE)
        if endc_match:
            snapshot["endc_available"] = endc_match.group(1).lower() == "true"

        return snapshot

    def wait_registered(self, timeout: float = 30.0) -> bool:
        """Poll `dumpsys telephony.registry` until `STATE_IN_SERVICE` or timeout."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            snap = self.get_radio_snapshot()
            if snap.get("registered"):
                return True
            time.sleep(0.5)
        return False

    def get_ip(self) -> Optional[str]:
        """Parse the active cellular IPv4 address from `adb shell ip addr`."""
        raw = self._shell("ip", "-4", "addr", "show", check=False)
        preferred_ip: Optional[str] = None
        fallback_ip: Optional[str] = None
        current_iface = ""

        for line in raw.splitlines():
            iface_match = re.match(r"^\d+:\s+([^:@]+)", line.strip())
            if iface_match:
                current_iface = iface_match.group(1)
                continue
            inet_match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/\d+", line)
            if not inet_match:
                continue
            ip = inet_match.group(1)
            if ip.startswith("127."):
                continue
            if self.interface_hint and self.interface_hint in current_iface:
                preferred_ip = ip
                break
            if any(prefix in current_iface for prefix in ("rmnet", "ccmni", "wwan", "usb")):
                preferred_ip = preferred_ip or ip
            elif fallback_ip is None:
                fallback_ip = ip

        return preferred_ip or fallback_ip

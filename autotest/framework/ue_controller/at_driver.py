"""Real 4G/5G industrial modem / CPE UE controller using serial AT commands."""

from __future__ import annotations

import re
import time
from typing import Any, Callable, Optional

from .base import UeController

try:
    import serial  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - optional dependency
    serial = None


class AtModemUeController(UeController):
    """Controls a 4G/5G cellular modem via AT commands (`AT+CFUN`, `AT+CEREG`, `AT+CGPADDR`, `AT+QENG`)."""

    def __init__(
        self,
        imsi: str,
        *,
        port: str = "COM3",
        baudrate: int = 115200,
        timeout_sec: float = 5.0,
        serial_factory: Optional[Callable[..., Any]] = None,
    ) -> None:
        super().__init__(imsi)
        self.port = port
        self.baudrate = baudrate
        self.timeout_sec = timeout_sec
        self._serial_factory = serial_factory
        self._conn: Any = None

    def _ensure_open(self) -> Any:
        if self._conn is not None:
            return self._conn
        if self._serial_factory is not None:
            self._conn = self._serial_factory(
                port=self.port,
                baudrate=self.baudrate,
                timeout=self.timeout_sec,
            )
            return self._conn
        if serial is None:
            raise RuntimeError(
                "pyserial is not installed; install it (`pip install pyserial`) "
                "to use AtModemUeController with a real serial port."
            )
        self._conn = serial.Serial(
            port=self.port,
            baudrate=self.baudrate,
            timeout=self.timeout_sec,
        )
        return self._conn

    def send_at(self, command: str, timeout: Optional[float] = None) -> str:
        """Send an AT command and read lines until `OK`, `ERROR`, or timeout."""
        conn = self._ensure_open()
        wire = command.strip() + "\r\n"
        conn.write(wire.encode("ascii"))
        if hasattr(conn, "flush"):
            conn.flush()

        deadline = time.monotonic() + (timeout or self.timeout_sec)
        lines: list[str] = []
        while time.monotonic() < deadline:
            raw_line = conn.readline()
            if not raw_line:
                if lines:
                    break
                continue
            text = (
                raw_line.decode("ascii", errors="replace").strip()
                if isinstance(raw_line, (bytes, bytearray))
                else str(raw_line).strip()
            )
            if not text:
                continue
            lines.append(text)
            if text == "OK" or text == "ERROR" or text.startswith("+CME ERROR") or text.startswith("+CMS ERROR"):
                break
        return "\n".join(lines)

    def enable_airplane_mode(self) -> None:
        """Set minimum functionality (`AT+CFUN=0`)."""
        resp = self.send_at("AT+CFUN=0")
        if "ERROR" in resp:
            raise RuntimeError(f"AT+CFUN=0 failed: {resp}")

    def disable_airplane_mode(self) -> None:
        """Restore full RF functionality (`AT+CFUN=1`)."""
        resp = self.send_at("AT+CFUN=1")
        if "ERROR" in resp:
            raise RuntimeError(f"AT+CFUN=1 failed: {resp}")

    def wait_registered(self, timeout: float = 30.0) -> bool:
        """Poll `AT+CEREG?` until stat is `1` (home) or `5` (roaming)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            resp = self.send_at("AT+CEREG?")
            match = re.search(r"\+CEREG:\s*\d+\s*,\s*(\d+)", resp)
            if match and int(match.group(1)) in (1, 5):
                return True
            time.sleep(0.5)
        return False

    def get_ip(self) -> Optional[str]:
        """Query assigned PDP IPv4 address via `AT+CGPADDR`."""
        resp = self.send_at("AT+CGPADDR")
        match = re.search(r"\+CGPADDR:\s*\d+\s*,\"?(\d+\.\d+\.\d+\.\d+)\"?", resp)
        if match:
            ip = match.group(1)
            if ip != "0.0.0.0":
                return ip
        return None

    def get_radio_snapshot(self) -> dict[str, Any]:
        """Query `AT+CEREG?` and `AT+QENG="servingcell"` for LTE/NR5G-NSA metrics."""
        cereg = self.send_at("AT+CEREG?")
        qeng = self.send_at('AT+QENG="servingcell"')
        cereg_match = re.search(r"\+CEREG:\s*\d+\s*,\s*(\d+)", cereg)
        cereg_stat = int(cereg_match.group(1)) if cereg_match else None
        return {
            "driver": "at",
            "port": self.port,
            "imsi": self.imsi,
            "cereg_stat": cereg_stat,
            "registered": cereg_stat in (1, 5),
            "nr5g_nsa_connected": "NR5G-NSA" in qeng.upper(),
            "cereg_raw": cereg,
            "servingcell_raw": qeng,
        }

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

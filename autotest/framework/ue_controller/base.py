"""Abstract interface for UE control drivers (ADB handset, AT modem, or mock/sim-enb)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional


class UeController(ABC):
    """Unified UE control abstraction used across all Layer 2 real-eNodeB test cases."""

    def __init__(self, imsi: str) -> None:
        self._imsi = imsi

    @property
    def imsi(self) -> str:
        """USIM IMSI associated with this UE."""
        return self._imsi

    @abstractmethod
    def enable_airplane_mode(self) -> None:
        """Disable UE RF / detach from the LTE/NSA network."""

    @abstractmethod
    def disable_airplane_mode(self) -> None:
        """Enable UE RF and initiate network search / EPS Attach."""

    @abstractmethod
    def wait_registered(self, timeout: float = 30.0) -> bool:
        """Wait until UE reports EPS registered state (returns `True` if registered)."""

    @abstractmethod
    def get_ip(self) -> Optional[str]:
        """Return the currently assigned IPv4 address on the cellular interface, if any."""

    @abstractmethod
    def get_radio_snapshot(self) -> dict[str, Any]:
        """Collect UE-side radio/telephony state snapshot for assertions and failure artifacts."""

    def close(self) -> None:
        """Release any underlying transport handles or child processes."""

    def __enter__(self) -> "UeController":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

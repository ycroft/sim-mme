"""GTP-U traffic KPI validator for throughput, packet loss, RTT, and EN-DC tunnel switch checks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .mme_client import MmeClient
from .models import FlowStats


@dataclass(frozen=True)
class TrafficExpectations:
    """Threshold criteria applied by `TrafficValidator.assert_stats`."""

    min_dl_mbps: Optional[float] = None
    min_ul_mbps: Optional[float] = None
    max_loss_ratio: Optional[float] = None
    max_rtt_ms: Optional[float] = None
    min_tunnel_switches: Optional[int] = None
    max_out_of_order: Optional[int] = None
    min_rx_packets: Optional[int] = None


class TrafficValidationError(AssertionError):
    """Raised when one or more GTP-U traffic KPI thresholds fail."""


class TrafficValidator:
    """Validates `FlowStats` snapshots against throughput, loss, latency, and EN-DC KPIs."""

    @staticmethod
    def assert_stats(
        stats: FlowStats,
        *,
        min_dl_mbps: Optional[float] = None,
        min_ul_mbps: Optional[float] = None,
        max_loss_ratio: Optional[float] = None,
        max_rtt_ms: Optional[float] = None,
        min_tunnel_switches: Optional[int] = None,
        max_out_of_order: Optional[int] = None,
        min_rx_packets: Optional[int] = None,
        expectations: Optional[TrafficExpectations] = None,
    ) -> FlowStats:
        """Assert that `stats` satisfies all configured KPI thresholds."""
        if expectations is not None:
            min_dl_mbps = expectations.min_dl_mbps if min_dl_mbps is None else min_dl_mbps
            min_ul_mbps = expectations.min_ul_mbps if min_ul_mbps is None else min_ul_mbps
            max_loss_ratio = (
                expectations.max_loss_ratio if max_loss_ratio is None else max_loss_ratio
            )
            max_rtt_ms = expectations.max_rtt_ms if max_rtt_ms is None else max_rtt_ms
            min_tunnel_switches = (
                expectations.min_tunnel_switches
                if min_tunnel_switches is None
                else min_tunnel_switches
            )
            max_out_of_order = (
                expectations.max_out_of_order if max_out_of_order is None else max_out_of_order
            )
            min_rx_packets = (
                expectations.min_rx_packets if min_rx_packets is None else min_rx_packets
            )

        failures: list[str] = []

        if min_dl_mbps is not None and stats.avg_dl_mbps < min_dl_mbps:
            failures.append(
                f"DL throughput {stats.avg_dl_mbps:.2f} Mbps < required {min_dl_mbps:.2f} Mbps"
            )
        if min_ul_mbps is not None and stats.avg_ul_mbps < min_ul_mbps:
            failures.append(
                f"UL throughput {stats.avg_ul_mbps:.2f} Mbps < required {min_ul_mbps:.2f} Mbps"
            )
        if max_loss_ratio is not None and stats.loss_ratio > max_loss_ratio:
            failures.append(
                f"Packet loss ratio {stats.loss_ratio:.4%} > max allowed {max_loss_ratio:.4%} "
                f"(lost={stats.lost_packets}, rx={stats.rx_packets})"
            )
        if max_rtt_ms is not None and stats.avg_rtt_ms > max_rtt_ms:
            failures.append(
                f"Average RTT {stats.avg_rtt_ms:.2f} ms > ceiling {max_rtt_ms:.2f} ms"
            )
        if min_tunnel_switches is not None and stats.tunnel_switch_count < min_tunnel_switches:
            failures.append(
                f"EN-DC/HO tunnel switches {stats.tunnel_switch_count} < required "
                f"{min_tunnel_switches}"
            )
        if max_out_of_order is not None and stats.out_of_order_packets > max_out_of_order:
            failures.append(
                f"Out-of-order packets {stats.out_of_order_packets} > max allowed "
                f"{max_out_of_order}"
            )
        if min_rx_packets is not None and stats.rx_packets < min_rx_packets:
            failures.append(
                f"Received packets {stats.rx_packets} < required {min_rx_packets}"
            )

        if failures:
            joined = "; ".join(failures)
            raise TrafficValidationError(
                f"Flow {stats.flow_id} failed traffic KPI validation: {joined}"
            )
        return stats

    @classmethod
    def assert_endc_hot_switch(
        cls,
        stats: FlowStats,
        *,
        min_dl_mbps: float,
        max_loss_ratio: float = 0.01,
        max_rtt_ms: Optional[float] = 50.0,
        min_tunnel_switches: int = 1,
    ) -> FlowStats:
        """Convenience assertion for EN-DC Option 3x MeNB -> SgNB hot tunnel switch."""
        return cls.assert_stats(
            stats,
            min_dl_mbps=min_dl_mbps,
            max_loss_ratio=max_loss_ratio,
            max_rtt_ms=max_rtt_ms,
            min_tunnel_switches=min_tunnel_switches,
        )

    @classmethod
    def run_and_validate(
        cls,
        mme: MmeClient,
        *,
        imsi: str,
        ebi: int = 5,
        duration_sec: float = 5.0,
        rate_mbps: Optional[float] = None,
        rate_mode: Optional[dict[str, Any] | str] = None,
        payload_size: int = 1360,
        protocol: str = "Udp",
        expectations: Optional[TrafficExpectations] = None,
    ) -> FlowStats:
        """Start a traffic flow, sample for `duration_sec`, stop cleanly, and validate KPIs."""
        flow = mme.start_traffic_flow(
            imsi=imsi,
            ebi=ebi,
            rate_mbps=rate_mbps,
            rate_mode=rate_mode,
            payload_size=payload_size,
            protocol=protocol,
        )
        try:
            sampled = mme.sample_traffic_stats(flow.flow_id, duration_sec=duration_sec)
        finally:
            try:
                stopped = mme.stop_traffic_flow(flow.flow_id)
            except Exception:
                stopped = None
        final_stats = sampled if sampled.tx_packets >= (stopped.tx_packets if stopped else 0) else stopped
        assert final_stats is not None
        if expectations is not None:
            cls.assert_stats(final_stats, expectations=expectations)
        return final_stats

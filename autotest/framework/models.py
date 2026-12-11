"""Pydantic v2 data models for the mme-simulator Control REST API and WebSocket event stream."""

from __future__ import annotations

from typing import Any, Generic, Optional, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

T = TypeVar("T")


class ApiModel(BaseModel):
    """Base model permitting forward-compatible extra fields from the Rust API."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)


class ApiResponse(ApiModel, Generic[T]):
    """Standard `{code, message, data}` JSON envelope returned by `/api/v1/*`."""

    code: int = 0
    message: str = "ok"
    data: Optional[T] = None


class HealthInfo(ApiModel):
    """Payload of `GET /api/v1/health`."""

    status: str = "ok"
    version: Optional[str] = None
    os: Optional[str] = None
    arch: Optional[str] = None
    sctp_backend: Optional[str] = None
    platform: Optional[str] = None
    transport_backend: Optional[str] = None


class EnbSummary(ApiModel):
    """Serializable eNodeB association snapshot matching `mme-core::EnbSummary`."""

    enb_id: str
    global_enb_id: Optional[Any] = None
    enb_name: Optional[str] = None
    peer_addr: Optional[str] = None
    local_addr: Optional[str] = None
    state: str = "operational"
    supported_tacs: list[int] = Field(default_factory=list)
    supported_plmns: list[Any] = Field(default_factory=list)
    ue_count: int = 0


class BearerSummary(ApiModel):
    """Runtime EPS bearer / E-RAB context matching `mme-core::BearerContext`."""

    ebi: int
    qci: int = 9
    ul_teid: Optional[int] = None
    dl_addr: Optional[str] = None
    dl_teid: Optional[int] = None
    is_endc_sgnb: bool = False


class UeSummary(ApiModel):
    """Serializable UE context snapshot matching `mme-core::UeSummary`."""

    imsi: str
    mme_ue_s1ap_id: Optional[int] = None
    enb_ue_s1ap_id: Optional[int] = None
    enb_id: Optional[str] = None
    guti: Optional[Any] = None
    emm_state: str = "deregistered"
    ue_ip: Optional[str] = None
    ciphering_algo: Optional[str] = None
    integrity_algo: Optional[str] = None
    ul_nas_count: Optional[int] = None
    dl_nas_count: Optional[int] = None
    dcnr_capable: bool = False
    ncc: int = 0
    bearers: list[BearerSummary] = Field(default_factory=list)


class FlowStats(ApiModel):
    """GTP-U traffic flow metrics matching `mme-gtpu::FlowStatsSnapshot`."""

    flow_id: int | str
    imsi: Optional[str] = None
    ebi: Optional[int] = None
    active: Optional[bool] = None
    tx_packets: int = 0
    tx_bytes: int = 0
    rx_packets: int = 0
    rx_bytes: int = 0
    lost_packets: int = 0
    out_of_order_packets: int = 0
    duplicate_packets: int = 0
    dl_bps: float = 0.0
    ul_bps: float = 0.0
    avg_rtt_us: float = 0.0
    tunnel_switches: int = 0

    @property
    def avg_dl_mbps(self) -> float:
        """Downlink throughput in Mbps (uses explicit `avg_dl_mbps` extra field if provided)."""
        extra = self.model_extra or {}
        if "avg_dl_mbps" in extra and extra["avg_dl_mbps"] is not None:
            return float(extra["avg_dl_mbps"])
        return self.dl_bps / 1_000_000.0

    @property
    def avg_ul_mbps(self) -> float:
        """Uplink throughput in Mbps (uses explicit `avg_ul_mbps` extra field if provided)."""
        extra = self.model_extra or {}
        if "avg_ul_mbps" in extra and extra["avg_ul_mbps"] is not None:
            return float(extra["avg_ul_mbps"])
        return self.ul_bps / 1_000_000.0

    @property
    def avg_rtt_ms(self) -> float:
        """Average round-trip latency in milliseconds."""
        extra = self.model_extra or {}
        if "avg_rtt_ms" in extra and extra["avg_rtt_ms"] is not None:
            return float(extra["avg_rtt_ms"])
        return self.avg_rtt_us / 1_000.0

    @property
    def loss_ratio(self) -> float:
        """Packet loss ratio in `[0.0, 1.0]`."""
        extra = self.model_extra or {}
        if "loss_ratio" in extra and extra["loss_ratio"] is not None:
            return float(extra["loss_ratio"])
        total = self.rx_packets + self.lost_packets
        if total > 0:
            return self.lost_packets / float(total)
        if self.tx_packets > 0 and self.lost_packets > 0:
            return min(1.0, self.lost_packets / float(self.tx_packets))
        return 0.0

    @property
    def tunnel_switch_count(self) -> int:
        """Alias for `tunnel_switches` (EN-DC Option 3x / HO S1-U path updates)."""
        extra = self.model_extra or {}
        if "tunnel_switch_count" in extra and extra["tunnel_switch_count"] is not None:
            return int(extra["tunnel_switch_count"])
        return int(self.tunnel_switches)


class HitRange(ApiModel):
    """1-based inclusive hit range (`from..=to`) matching `mme-fault::HitRange`."""

    from_: int = Field(alias="from", ge=1)
    to: Optional[int] = Field(default=None, ge=1)


class FaultMatcher(ApiModel):
    """Multi-criteria rule matcher matching `mme-fault::FaultMatcher`."""

    enb_id: Optional[str] = None
    imsi: Optional[str] = None
    imsi_prefix: Optional[str] = None
    s1ap_procedure_code: Optional[int] = None
    s1ap_pdu_choice: Optional[str] = None
    nas_msg_type: Optional[int] = None
    nth_hit: Optional[HitRange] = None


class FaultRule(ApiModel):
    """Programmable fault-injection rule matching `mme-fault::FaultRule`."""

    id: str
    enabled: bool = True
    priority: int = 0
    hook_point: str
    matcher: FaultMatcher = Field(default_factory=FaultMatcher)
    actions: list[dict[str, Any]] = Field(default_factory=list)
    total_matches: Optional[int] = None
    applied_hits: Optional[int] = None

    def to_api_payload(self) -> dict[str, Any]:
        """Serialize strictly for `POST /api/v1/faults` using Rust JSON aliases."""
        return self.model_dump(
            by_alias=True,
            exclude_none=True,
            exclude={"total_matches", "applied_hits"},
        )


class PcapSession(ApiModel):
    """PCAPNG recording session returned by `/api/v1/pcap/sessions`."""

    session_id: str = Field(alias="id")
    name: str = ""
    path: Optional[str] = None
    gtpu_mode: Optional[str] = None
    active: bool = True
    packets_written: int = 0
    bytes_written: int = 0

    @property
    def id(self) -> str:
        """Convenience alias for `session_id`."""
        return self.session_id


class SignalingEvent(ApiModel):
    """Real-time control-plane event streamed over `/api/v1/ws/events`."""

    seq: int = 0
    timestamp_ns: int = 0
    topic: str = "signaling"
    direction: str = "INTERNAL"
    layer: str = "S1AP"
    enb_id: Optional[str] = None
    imsi: Optional[str] = None
    mme_ue_s1ap_id: Optional[int] = None
    enb_ue_s1ap_id: Optional[int] = None
    s1ap_procedure: Optional[str] = None
    s1ap_pdu_type: Optional[str] = None
    nas_msg: Optional[str] = None
    summary: str = ""
    fault_applied: list[str] = Field(default_factory=list)
    raw_hex: Optional[str] = None

    @field_validator("fault_applied", mode="before")
    @classmethod
    def _coerce_fault_applied(cls, value: Any) -> list[str]:
        if value is None:
            return []
        return list(value)

    def __getitem__(self, key: str) -> Any:
        """Support dictionary-style access (`evt['summary']`) alongside attribute access."""
        if hasattr(self, key):
            return getattr(self, key)
        if self.model_extra and key in self.model_extra:
            return self.model_extra[key]
        raise KeyError(key)

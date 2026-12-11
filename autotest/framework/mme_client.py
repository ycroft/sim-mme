"""Control-plane HTTP REST client and WebSocket real-time signaling event capture engine."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlencode, urlparse, urlunparse

import httpx
from websockets.exceptions import ConnectionClosed
from websockets.sync.client import connect as ws_connect

from .models import (
    ApiResponse,
    EnbSummary,
    FaultRule,
    FlowStats,
    HealthInfo,
    PcapSession,
    SignalingEvent,
    UeSummary,
)


class MmeApiError(RuntimeError):
    """Raised when the mme-simulator REST API returns an HTTP or envelope error."""

    def __init__(
        self,
        message: str,
        *,
        status_code: Optional[int] = None,
        api_code: Optional[int] = None,
        payload: Any = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.api_code = api_code
        self.payload = payload


class EventTimeoutError(TimeoutError):
    """Raised when an expected WebSocket signaling event is not observed in time."""


def _normalize_name(value: Optional[str]) -> str:
    """Normalize S1AP/NAS names for tolerant matching (case/separator insensitive)."""
    if not value:
        return ""
    return "".join(ch for ch in value.lower() if ch.isalnum())


def _derive_ws_url(base_url: str, ws_url: Optional[str] = None) -> str:
    """Resolve the WebSocket events endpoint URL from `ws_url` or `base_url`."""
    if ws_url:
        return ws_url
    parsed = urlparse(base_url)
    scheme = "wss" if parsed.scheme == "https" else "ws"
    path = parsed.path.rstrip("/")
    if not path.endswith("/api/v1/ws/events"):
        path = f"{path}/api/v1/ws/events"
    return urlunparse((scheme, parsed.netloc, path, "", "", ""))


class EventCapture:
    """Context manager streaming `/api/v1/ws/events` on a background thread for test assertions."""

    def __init__(
        self,
        ws_url: str,
        *,
        imsi: Optional[str] = None,
        topics: Optional[list[str] | str] = None,
        api_token: Optional[str] = None,
        connect_timeout: float = 5.0,
        event_sink: Optional[list[SignalingEvent]] = None,
    ) -> None:
        self._base_ws_url = ws_url
        self._imsi = imsi
        self._topics = topics
        self._api_token = api_token
        self._connect_timeout = connect_timeout
        self._event_sink = event_sink

        self._events: list[SignalingEvent] = []
        self._cond = threading.Condition()
        self._stop_event = threading.Event()
        self._connected_event = threading.Event()
        self._error: Optional[BaseException] = None
        self._ws: Any = None
        self._thread: Optional[threading.Thread] = None

    @property
    def url(self) -> str:
        """Full WebSocket URL including optional `topics` and `imsi` query filters."""
        params: dict[str, str] = {}
        if self._topics:
            if isinstance(self._topics, str):
                params["topics"] = self._topics
            else:
                params["topics"] = ",".join(self._topics)
        if self._imsi:
            params["imsi"] = self._imsi
        if not params:
            return self._base_ws_url
        sep = "&" if "?" in self._base_ws_url else "?"
        return f"{self._base_ws_url}{sep}{urlencode(params)}"

    def start(self) -> "EventCapture":
        """Start the background WebSocket listener thread and wait until connected."""
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop_event.clear()
        self._connected_event.clear()
        self._error = None
        self._thread = threading.Thread(
            target=self._run_loop,
            name=f"mme-ws-capture-{self._imsi or 'all'}",
            daemon=True,
        )
        self._thread.start()
        if not self._connected_event.wait(timeout=self._connect_timeout):
            self.stop()
            raise TimeoutError(
                f"Timed out connecting to WebSocket event stream {self.url} "
                f"after {self._connect_timeout:.1f}s"
            )
        if self._error is not None:
            err = self._error
            self.stop()
            raise RuntimeError(f"Failed to connect to WebSocket {self.url}: {err}") from err
        return self

    def stop(self) -> None:
        """Close the WebSocket connection and join the background thread."""
        self._stop_event.set()
        ws = self._ws
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._thread = None
        self._ws = None

    def __enter__(self) -> "EventCapture":
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()

    def _run_loop(self) -> None:
        headers: dict[str, str] = {}
        if self._api_token:
            headers["Authorization"] = f"Bearer {self._api_token}"

        try:
            with ws_connect(
                self.url,
                additional_headers=headers or None,
                open_timeout=self._connect_timeout,
                close_timeout=2.0,
            ) as ws:
                self._ws = ws
                self._connected_event.set()
                while not self._stop_event.is_set():
                    try:
                        raw = ws.recv(timeout=0.2)
                    except TimeoutError:
                        continue
                    except ConnectionClosed:
                        break
                    if raw is None:
                        continue
                    if isinstance(raw, bytes):
                        raw = raw.decode("utf-8", errors="replace")
                    self._ingest_raw_message(raw)
        except BaseException as exc:
            if not self._stop_event.is_set():
                self._error = exc
            self._connected_event.set()
        finally:
            self._ws = None
            with self._cond:
                self._cond.notify_all()

    def _ingest_raw_message(self, raw: str) -> None:
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return
        if isinstance(payload, dict) and "data" in payload and "topic" not in payload:
            inner = payload["data"]
            if isinstance(inner, dict):
                payload = inner
        if not isinstance(payload, dict):
            return
        event = SignalingEvent.model_validate(payload)
        if self._imsi and event.imsi and event.imsi != self._imsi:
            return
        with self._cond:
            self._events.append(event)
            if self._event_sink is not None:
                self._event_sink.append(event)
            self._cond.notify_all()

    def all_events(self) -> list[SignalingEvent]:
        """Return a shallow copy of all events captured so far."""
        with self._cond:
            return list(self._events)

    def clear(self) -> None:
        """Clear buffered events."""
        with self._cond:
            self._events.clear()

    def wait_for_event(
        self,
        predicate: Callable[[SignalingEvent], bool],
        timeout: float = 15.0,
        *,
        description: str = "matching signaling event",
        min_seq: int = 0,
    ) -> SignalingEvent:
        """Block until a captured event satisfies `predicate`, or raise `EventTimeoutError`."""
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                for event in self._events:
                    if event.seq >= min_seq and predicate(event):
                        return event
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    seen_summary = [
                        f"seq={e.seq} {e.direction} {e.layer} "
                        f"s1ap={e.s1ap_procedure} nas={e.nas_msg} ({e.summary})"
                        for e in self._events[-10:]
                    ]
                    raise EventTimeoutError(
                        f"Timed out after {timeout:.1f}s waiting for {description}. "
                        f"Captured {len(self._events)} event(s); recent: {seen_summary}"
                    )
                self._cond.wait(timeout=min(remaining, 0.25))

    def wait_for_s1ap(
        self,
        procedure: str,
        timeout: float = 15.0,
        *,
        direction: Optional[str] = None,
        pdu_type: Optional[str] = None,
        min_seq: int = 0,
    ) -> SignalingEvent:
        """Wait for an S1AP signaling event matching `procedure`."""
        target_proc = _normalize_name(procedure)
        target_dir = direction.upper() if direction else None
        target_pdu = _normalize_name(pdu_type) if pdu_type else None

        def _match(ev: SignalingEvent) -> bool:
            if _normalize_name(ev.s1ap_procedure) != target_proc:
                return False
            if target_dir and ev.direction.upper() != target_dir:
                return False
            if target_pdu and _normalize_name(ev.s1ap_pdu_type) != target_pdu:
                return False
            return True

        return self.wait_for_event(
            _match,
            timeout=timeout,
            description=f"S1AP procedure '{procedure}'",
            min_seq=min_seq,
        )

    def wait_for_nas(
        self,
        msg_name: str,
        timeout: float = 15.0,
        *,
        direction: Optional[str] = None,
        min_seq: int = 0,
    ) -> SignalingEvent:
        """Wait for a NAS signaling event matching `msg_name`."""
        target_msg = _normalize_name(msg_name)
        target_dir = direction.upper() if direction else None

        def _match(ev: SignalingEvent) -> bool:
            if _normalize_name(ev.nas_msg) != target_msg:
                return False
            if target_dir and ev.direction.upper() != target_dir:
                return False
            return True

        return self.wait_for_event(
            _match,
            timeout=timeout,
            description=f"NAS message '{msg_name}'",
            min_seq=min_seq,
        )


class MmeClient:
    """Synchronous REST + WebSocket control client for mme-simulator `/api/v1`."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        *,
        ws_url: Optional[str] = None,
        api_token: Optional[str] = None,
        timeout: float = 15.0,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.ws_url = _derive_ws_url(self.base_url, ws_url)
        self.api_token = api_token
        self.timeout = timeout

        headers = {"Accept": "application/json"}
        if api_token:
            headers["Authorization"] = f"Bearer {api_token}"
        self._client = httpx.Client(
            base_url=self.base_url,
            headers=headers,
            timeout=timeout,
            transport=transport,
        )
        self._captured_events_log: list[SignalingEvent] = []

    def close(self) -> None:
        """Close the underlying `httpx.Client` connection pool."""
        self._client.close()

    def __enter__(self) -> "MmeClient":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def reset_recorded_events(self) -> None:
        """Clear the per-test accumulated signaling event log used by ArtifactCollector."""
        self._captured_events_log.clear()

    def recorded_events(self) -> list[SignalingEvent]:
        """Return all WebSocket signaling events captured since `reset_recorded_events()`."""
        return list(self._captured_events_log)

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        json_body: Optional[dict[str, Any]] = None,
    ) -> Any:
        response = self._client.request(method, path, params=params, json=json_body)
        if response.status_code >= 400:
            raise MmeApiError(
                f"{method} {path} failed with HTTP {response.status_code}: {response.text}",
                status_code=response.status_code,
            )
        if not response.content:
            return None
        raw = response.json()
        if isinstance(raw, dict) and "code" in raw and "message" in raw:
            envelope = ApiResponse[Any].model_validate(raw)
            if envelope.code != 0:
                raise MmeApiError(
                    f"{method} {path} returned API error code={envelope.code}: {envelope.message}",
                    status_code=response.status_code,
                    api_code=envelope.code,
                    payload=envelope.data,
                )
            return envelope.data
        return raw

    # ------------------------------------------------------------------
    # System & Configuration
    # ------------------------------------------------------------------

    def health(self) -> HealthInfo:
        """`GET /api/v1/health`."""
        data = self._request("GET", "/api/v1/health") or {}
        return HealthInfo.model_validate(data)

    def get_config(self) -> dict[str, Any]:
        """`GET /api/v1/config`."""
        data = self._request("GET", "/api/v1/config")
        return dict(data) if isinstance(data, dict) else {"value": data}

    def update_security(
        self,
        ciphering_order: list[str],
        integrity_order: list[str],
    ) -> dict[str, Any]:
        """`PATCH /api/v1/config/security`."""
        payload = {
            "ciphering_order": ciphering_order,
            "integrity_order": integrity_order,
        }
        data = self._request("PATCH", "/api/v1/config/security", json_body=payload)
        return dict(data) if isinstance(data, dict) else {"value": data}

    # ------------------------------------------------------------------
    # Local HSS Subscribers
    # ------------------------------------------------------------------

    def list_subscribers(self, imsi: Optional[str] = None) -> list[dict[str, Any]]:
        """`GET /api/v1/subscribers`."""
        params = {"imsi": imsi} if imsi else None
        data = self._request("GET", "/api/v1/subscribers", params=params)
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and isinstance(data.get("items"), list):
            return list(data["items"])
        return []

    def upsert_subscriber(self, imsi: str, payload: dict[str, Any]) -> dict[str, Any]:
        """`PUT /api/v1/subscribers/{imsi}`."""
        body = {"imsi": imsi, **payload}
        data = self._request("PUT", f"/api/v1/subscribers/{imsi}", json_body=body)
        return dict(data) if isinstance(data, dict) else {"imsi": imsi, "value": data}

    def update_subscriber(self, imsi: str, **kwargs: Any) -> dict[str, Any]:
        """Convenience wrapper around `upsert_subscriber(imsi, kwargs)`."""
        return self.upsert_subscriber(imsi, kwargs)

    def delete_subscriber(self, imsi: str) -> dict[str, Any]:
        """`DELETE /api/v1/subscribers/{imsi}`."""
        data = self._request("DELETE", f"/api/v1/subscribers/{imsi}")
        return dict(data) if isinstance(data, dict) else {"deleted": imsi}

    # ------------------------------------------------------------------
    # eNodeB Associations
    # ------------------------------------------------------------------

    def list_enbs(self) -> list[EnbSummary]:
        """`GET /api/v1/enbs`."""
        data = self._request("GET", "/api/v1/enbs") or []
        return [EnbSummary.model_validate(item) for item in data]

    def reset_enb(
        self,
        enb_id: str,
        payload: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """`POST /api/v1/enbs/{enb_id}/reset`."""
        data = self._request(
            "POST",
            f"/api/v1/enbs/{enb_id}/reset",
            json_body=payload or {"scope": "all"},
        )
        return dict(data) if isinstance(data, dict) else {"enb_id": enb_id}

    def disconnect_enb(
        self,
        enb_id: str,
        *,
        mode: str = "abort",
        cause_hex: Optional[str] = None,
    ) -> dict[str, Any]:
        """`POST /api/v1/enbs/{enb_id}/disconnect`."""
        body: dict[str, Any] = {"mode": mode}
        if cause_hex is not None:
            body["cause_hex"] = cause_hex
        data = self._request("POST", f"/api/v1/enbs/{enb_id}/disconnect", json_body=body)
        return dict(data) if isinstance(data, dict) else {"enb_id": enb_id, "mode": mode}

    # ------------------------------------------------------------------
    # UE Contexts & Active Signaling
    # ------------------------------------------------------------------

    def list_ues(self) -> list[UeSummary]:
        """`GET /api/v1/ues`."""
        data = self._request("GET", "/api/v1/ues") or []
        return [UeSummary.model_validate(item) for item in data]

    def get_ue(self, imsi: str) -> UeSummary:
        """`GET /api/v1/ues/{imsi}`."""
        data = self._request("GET", f"/api/v1/ues/{imsi}")
        return UeSummary.model_validate(data)

    def trigger_paging(
        self,
        imsi: str,
        payload: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """`POST /api/v1/ues/{imsi}/paging`."""
        data = self._request("POST", f"/api/v1/ues/{imsi}/paging", json_body=payload or {})
        return dict(data) if isinstance(data, dict) else {"imsi": imsi}

    def trigger_detach(
        self,
        imsi: str,
        cause: Optional[int] = None,
        *,
        reattach_required: Optional[bool] = None,
    ) -> dict[str, Any]:
        """`POST /api/v1/ues/{imsi}/detach`."""
        body: dict[str, Any] = {}
        if cause is not None:
            body["cause"] = cause
        if reattach_required is not None:
            body["reattach_required"] = reattach_required
        data = self._request("POST", f"/api/v1/ues/{imsi}/detach", json_body=body)
        return dict(data) if isinstance(data, dict) else {"imsi": imsi}

    def create_dedicated_bearer(
        self,
        imsi: str,
        *,
        qci: int = 1,
        arp: int = 1,
        gbr_dl: Optional[int] = None,
        gbr_ul: Optional[int] = None,
        mbr_dl: Optional[int] = None,
        mbr_ul: Optional[int] = None,
        tft: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """`POST /api/v1/ues/{imsi}/bearers`."""
        body: dict[str, Any] = {"qci": qci, "arp": arp}
        if gbr_dl is not None:
            body["gbr_dl"] = gbr_dl
        if gbr_ul is not None:
            body["gbr_ul"] = gbr_ul
        if mbr_dl is not None:
            body["mbr_dl"] = mbr_dl
        if mbr_ul is not None:
            body["mbr_ul"] = mbr_ul
        if tft is not None:
            body["tft"] = tft
        data = self._request("POST", f"/api/v1/ues/{imsi}/bearers", json_body=body)
        return dict(data) if isinstance(data, dict) else {"imsi": imsi, "qci": qci}

    def release_bearer(self, imsi: str, ebi: int) -> dict[str, Any]:
        """`DELETE /api/v1/ues/{imsi}/bearers/{ebi}`."""
        data = self._request("DELETE", f"/api/v1/ues/{imsi}/bearers/{ebi}")
        return dict(data) if isinstance(data, dict) else {"imsi": imsi, "ebi": ebi}

    def release_context(self, imsi: str, cause: Optional[Any] = None) -> dict[str, Any]:
        """`POST /api/v1/ues/{imsi}/release-context`."""
        body: dict[str, Any] = {}
        if cause is not None:
            body["cause"] = cause
        data = self._request("POST", f"/api/v1/ues/{imsi}/release-context", json_body=body)
        return dict(data) if isinstance(data, dict) else {"imsi": imsi}

    # ------------------------------------------------------------------
    # Fault Injection Engine
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_fault_rule(item: dict[str, Any]) -> FaultRule:
        if "rule" in item and isinstance(item["rule"], dict):
            merged = dict(item["rule"])
            if "total_matches" in item:
                merged["total_matches"] = item["total_matches"]
            if "applied_hits" in item:
                merged["applied_hits"] = item["applied_hits"]
            return FaultRule.model_validate(merged)
        return FaultRule.model_validate(item)

    def list_faults(self) -> list[FaultRule]:
        """`GET /api/v1/faults`."""
        data = self._request("GET", "/api/v1/faults") or []
        return [self._parse_fault_rule(item) for item in data]

    def upsert_fault(self, rule: FaultRule | dict[str, Any]) -> FaultRule:
        """`POST /api/v1/faults`."""
        payload = rule.to_api_payload() if isinstance(rule, FaultRule) else dict(rule)
        data = self._request("POST", "/api/v1/faults", json_body=payload)
        return self._parse_fault_rule(data)

    def set_fault_enabled(self, rule_id: str, enabled: bool) -> FaultRule:
        """`PATCH /api/v1/faults/{rule_id}`."""
        data = self._request(
            "PATCH",
            f"/api/v1/faults/{rule_id}",
            json_body={"enabled": enabled},
        )
        return self._parse_fault_rule(data)

    def delete_fault(self, rule_id: str) -> dict[str, Any]:
        """`DELETE /api/v1/faults/{rule_id}`."""
        data = self._request("DELETE", f"/api/v1/faults/{rule_id}")
        return dict(data) if isinstance(data, dict) else {"deleted": rule_id}

    def clear_faults(self) -> dict[str, Any]:
        """`DELETE /api/v1/faults`."""
        data = self._request("DELETE", "/api/v1/faults")
        return dict(data) if isinstance(data, dict) else {"cleared": True}

    # ------------------------------------------------------------------
    # GTP-U Traffic Generator
    # ------------------------------------------------------------------

    def list_traffic_flows(self) -> list[FlowStats]:
        """`GET /api/v1/traffic/flows`."""
        data = self._request("GET", "/api/v1/traffic/flows") or []
        return [FlowStats.model_validate(item) for item in data]

    def start_traffic_flow(
        self,
        *,
        imsi: Optional[str] = None,
        ebi: int = 5,
        rate_mbps: Optional[float] = None,
        rate_mode: Optional[dict[str, Any] | str] = None,
        payload_size: int = 1360,
        protocol: str = "Udp",
        duration_ms: Optional[int] = None,
        echo_loopback: bool = True,
        **extra: Any,
    ) -> FlowStats:
        """`POST /api/v1/traffic/flows`."""
        body: dict[str, Any] = {
            "ebi": ebi,
            "payload_size": payload_size,
            "protocol": protocol,
            "echo_loopback": echo_loopback,
            **extra,
        }
        if imsi is not None:
            body["imsi"] = imsi
        if rate_mode is not None:
            body["rate_mode"] = rate_mode
        elif rate_mbps is not None:
            body["rate_mbps"] = rate_mbps
            body["rate_mode"] = {"Cbr": {"bps": int(rate_mbps * 1_000_000)}}
        if duration_ms is not None:
            body["duration_ms"] = duration_ms
        data = self._request("POST", "/api/v1/traffic/flows", json_body=body)
        return FlowStats.model_validate(data)

    def update_traffic_flow(
        self,
        flow_id: int | str,
        *,
        rate_mbps: Optional[float] = None,
        rate_mode: Optional[dict[str, Any] | str] = None,
    ) -> FlowStats:
        """`PATCH /api/v1/traffic/flows/{flow_id}`."""
        body: dict[str, Any] = {}
        if rate_mode is not None:
            body["rate_mode"] = rate_mode
        if rate_mbps is not None:
            body["rate_mbps"] = rate_mbps
            body.setdefault("rate_mode", {"Cbr": {"bps": int(rate_mbps * 1_000_000)}})
        data = self._request("PATCH", f"/api/v1/traffic/flows/{flow_id}", json_body=body)
        return FlowStats.model_validate(data)

    def stop_traffic_flow(self, flow_id: int | str) -> FlowStats:
        """`DELETE /api/v1/traffic/flows/{flow_id}`."""
        data = self._request("DELETE", f"/api/v1/traffic/flows/{flow_id}")
        return FlowStats.model_validate(data)

    def sample_traffic_stats(
        self,
        flow_id: int | str,
        duration_sec: float = 0.0,
    ) -> FlowStats:
        """Wait `duration_sec` seconds and fetch the latest `FlowStats` for `flow_id`."""
        if duration_sec > 0:
            time.sleep(duration_sec)
        flows = self.list_traffic_flows()
        for flow in flows:
            if str(flow.flow_id) == str(flow_id):
                return flow
        raise MmeApiError(f"Traffic flow '{flow_id}' not found in /api/v1/traffic/flows")

    # ------------------------------------------------------------------
    # PCAPNG Recording
    # ------------------------------------------------------------------

    def start_pcap_session(
        self,
        name: str,
        gtpu_mode: Optional[str] = None,
    ) -> PcapSession:
        """`POST /api/v1/pcap/sessions`."""
        body: dict[str, Any] = {"name": name}
        if gtpu_mode is not None:
            body["gtpu_mode"] = gtpu_mode
        data = self._request("POST", "/api/v1/pcap/sessions", json_body=body)
        return PcapSession.model_validate(data)

    def stop_pcap_session(self, session_id: str) -> PcapSession:
        """`POST /api/v1/pcap/sessions/{id}/stop`."""
        data = self._request("POST", f"/api/v1/pcap/sessions/{session_id}/stop")
        if isinstance(data, dict):
            data = {
                "id": session_id,
                "active": False,
                **data,
            }
        return PcapSession.model_validate(data)

    def download_pcap(self, session_id: str, dest_path: str | Path) -> Path:
        """`GET /api/v1/pcap/sessions/{id}/download` and write bytes to `dest_path`."""
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self._client.stream("GET", f"/api/v1/pcap/sessions/{session_id}/download") as resp:
            if resp.status_code >= 400:
                body = resp.read().decode("utf-8", errors="replace")
                raise MmeApiError(
                    f"GET /api/v1/pcap/sessions/{session_id}/download failed "
                    f"with HTTP {resp.status_code}: {body}",
                    status_code=resp.status_code,
                )
            with dest.open("wb") as fh:
                for chunk in resp.iter_bytes():
                    fh.write(chunk)
        return dest

    # ------------------------------------------------------------------
    # Real-time WebSocket Event Capture
    # ------------------------------------------------------------------

    def capture_events(
        self,
        *,
        imsi: Optional[str] = None,
        topics: Optional[list[str] | str] = None,
        connect_timeout: float = 5.0,
    ) -> EventCapture:
        """Create an `EventCapture` context manager subscribed to `/api/v1/ws/events`."""
        return EventCapture(
            self.ws_url,
            imsi=imsi,
            topics=topics,
            api_token=self.api_token,
            connect_timeout=connect_timeout,
            event_sink=self._captured_events_log,
        )

"""Self-contained unit tests proving the autotest framework works end-to-end without RF hardware."""

from __future__ import annotations

import json
import struct
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator, Optional, Sequence
from urllib.parse import parse_qs, urlparse

import pytest
from websockets.sync.server import serve as ws_serve

from framework import (
    AdbUeController,
    ArtifactCollector,
    AtModemUeController,
    EventTimeoutError,
    FaultMatcher,
    FaultRule,
    FlowStats,
    HitRange,
    MmeApiError,
    MmeClient,
    MockUeController,
    TrafficExpectations,
    TrafficValidationError,
    TrafficValidator,
    create_ue_controller,
)


def _build_minimal_pcapng_shb() -> bytes:
    """Build a valid 28-byte PCAPNG Section Header Block (SHB) for download verification."""
    # Block Type = 0x0A0D0D0A, Block Total Length = 28, Byte-Order Magic = 0x1A2B3C4D,
    # Major = 1, Minor = 0, Section Length = -1 (unspecified), Trailing Length = 28.
    return struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)


class _MockMmeState:
    """In-memory state backing the mock `/api/v1` REST + `/api/v1/ws/events` server."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.expected_token: Optional[str] = "unit-secret-token"
        self.security = {
            "ciphering_order": ["EEA2", "EEA1", "EEA0"],
            "integrity_order": ["EIA2", "EIA1"],
        }
        self.subscribers: dict[str, dict[str, Any]] = {
            "001010000000001": {
                "imsi": "001010000000001",
                "apn": "internet",
                "default_qci": 9,
                "allow_endc": True,
            }
        }
        self.enbs: dict[str, dict[str, Any]] = {
            "0x00102": {
                "enb_id": "0x00102",
                "enb_name": "lab-enb-01",
                "peer_addr": "192.168.10.50:36412",
                "local_addr": "192.168.10.10:36412",
                "state": "operational",
                "supported_tacs": [1],
                "supported_plmns": [{"mcc": "001", "mnc": "01"}],
                "ue_count": 1,
            }
        }
        self.ues: dict[str, dict[str, Any]] = {
            "001010000000001": {
                "imsi": "001010000000001",
                "mme_ue_s1ap_id": 12,
                "enb_ue_s1ap_id": 45,
                "enb_id": "0x00102",
                "emm_state": "registered_connected",
                "ue_ip": "10.45.0.2",
                "ciphering_algo": "EEA2",
                "integrity_algo": "EIA2",
                "dcnr_capable": True,
                "ncc": 0,
                "bearers": [
                    {
                        "ebi": 5,
                        "qci": 9,
                        "ul_teid": 1001,
                        "dl_addr": "192.168.10.52:2152",
                        "dl_teid": 2002,
                        "is_endc_sgnb": True,
                    }
                ],
            }
        }
        self.faults: dict[str, dict[str, Any]] = {}
        self.flows: dict[str, dict[str, Any]] = {}
        self.next_flow_id = 1
        self.pcaps: dict[str, dict[str, Any]] = {}
        self.next_pcap_id = 1
        self.actions_log: list[tuple[str, str]] = []

        # WebSocket broadcast subscribers
        self.ws_clients: list[Any] = []
        self.ws_event_seq = 100

    def publish_event(self, event: dict[str, Any]) -> None:
        with self.lock:
            self.ws_event_seq += 1
            full = {
                "seq": event.get("seq", self.ws_event_seq),
                "timestamp_ns": event.get("timestamp_ns", time.time_ns()),
                "topic": event.get("topic", "signaling"),
                "direction": event.get("direction", "UL"),
                "layer": event.get("layer", "S1AP+NAS"),
                "enb_id": event.get("enb_id", "0x00102"),
                "imsi": event.get("imsi"),
                "s1ap_procedure": event.get("s1ap_procedure"),
                "s1ap_pdu_type": event.get("s1ap_pdu_type"),
                "nas_msg": event.get("nas_msg"),
                "summary": event.get("summary", ""),
                "fault_applied": event.get("fault_applied", []),
                "raw_hex": event.get("raw_hex"),
            }
            payload = json.dumps(full)
            clients = list(self.ws_clients)
        for ws in clients:
            try:
                ws.send(payload)
            except Exception:
                pass


class _LocalMockMmeServer:
    """Starts a local ThreadingHTTPServer + WebSocket server on ephemeral loopback ports."""

    def __init__(self) -> None:
        self.state = _MockMmeState()
        self._http_server: Optional[ThreadingHTTPServer] = None
        self._http_thread: Optional[threading.Thread] = None
        self._ws_server: Any = None
        self._ws_thread: Optional[threading.Thread] = None
        self.base_url = ""
        self.ws_url = ""

    def start(self) -> "_LocalMockMmeServer":
        state = self.state

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, status: int, code: int, message: str, data: Any) -> None:
                body = json.dumps({"code": code, "message": message, "data": data}).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0:
                    return {}
                raw = self.rfile.read(length)
                return json.loads(raw.decode("utf-8"))

            def _check_auth(self) -> bool:
                if state.expected_token:
                    auth = self.headers.get("Authorization")
                    if auth != f"Bearer {state.expected_token}":
                        self._send_json(401, 401, "unauthorized", None)
                        return False
                return True

            def do_GET(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                path = parsed.path
                qs = parse_qs(parsed.query)

                if path == "/api/v1/health":
                    self._send_json(
                        200,
                        0,
                        "ok",
                        {
                            "status": "ok",
                            "version": "0.1.0-mock",
                            "platform": "windows",
                            "transport_backend": "userspace-sctp",
                        },
                    )
                elif path == "/api/v1/config":
                    self._send_json(200, 0, "ok", {"plmn": "00101", "security": state.security})
                elif path == "/api/v1/subscribers":
                    imsi_filter = qs.get("imsi", [None])[0]
                    items = list(state.subscribers.values())
                    if imsi_filter:
                        items = [s for s in items if s["imsi"] == imsi_filter]
                    self._send_json(200, 0, "ok", items)
                elif path == "/api/v1/enbs":
                    self._send_json(200, 0, "ok", list(state.enbs.values()))
                elif path == "/api/v1/ues":
                    self._send_json(200, 0, "ok", list(state.ues.values()))
                elif path.startswith("/api/v1/ues/"):
                    imsi = path.split("/")[-1]
                    if imsi not in state.ues:
                        self._send_json(404, 404, "ue not found", None)
                    else:
                        self._send_json(200, 0, "ok", state.ues[imsi])
                elif path == "/api/v1/faults":
                    wrapped = [
                        {"rule": rule, "total_matches": 2, "applied_hits": 1}
                        for rule in state.faults.values()
                    ]
                    self._send_json(200, 0, "ok", wrapped)
                elif path == "/api/v1/traffic/flows":
                    self._send_json(200, 0, "ok", list(state.flows.values()))
                elif path.startswith("/api/v1/pcap/sessions/") and path.endswith("/download"):
                    session_id = path.split("/")[-2]
                    if session_id not in state.pcaps:
                        self._send_json(404, 404, "pcap session not found", None)
                        return
                    pcap_bytes = _build_minimal_pcapng_shb()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(pcap_bytes)))
                    self.end_headers()
                    self.wfile.write(pcap_bytes)
                elif path == "/api/v1/error-envelope":
                    self._send_json(200, 1001, "simulated api error", None)
                else:
                    self._send_json(404, 404, f"unknown GET {path}", None)

            def do_PUT(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                path = urlparse(self.path).path
                body = self._read_json()
                if path.startswith("/api/v1/subscribers/"):
                    imsi = path.split("/")[-1]
                    existing = dict(state.subscribers.get(imsi, {"imsi": imsi}))
                    existing.update(body)
                    existing["imsi"] = imsi
                    state.subscribers[imsi] = existing
                    self._send_json(200, 0, "ok", existing)
                else:
                    self._send_json(404, 404, f"unknown PUT {path}", None)

            def do_PATCH(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                path = urlparse(self.path).path
                body = self._read_json()
                if path == "/api/v1/config/security":
                    state.security.update(body)
                    self._send_json(200, 0, "ok", state.security)
                elif path.startswith("/api/v1/faults/"):
                    rule_id = path.split("/")[-1]
                    if rule_id not in state.faults:
                        self._send_json(404, 404, "fault not found", None)
                        return
                    state.faults[rule_id].update(body)
                    self._send_json(200, 0, "ok", state.faults[rule_id])
                elif path.startswith("/api/v1/traffic/flows/"):
                    flow_id = path.split("/")[-1]
                    if flow_id not in state.flows:
                        self._send_json(404, 404, "flow not found", None)
                        return
                    if "rate_mbps" in body:
                        state.flows[flow_id]["dl_bps"] = float(body["rate_mbps"]) * 1_000_000.0
                    self._send_json(200, 0, "ok", state.flows[flow_id])
                else:
                    self._send_json(404, 404, f"unknown PATCH {path}", None)

            def do_POST(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                path = urlparse(self.path).path
                body = self._read_json()

                if path.startswith("/api/v1/enbs/") and path.endswith("/reset"):
                    enb_id = path.split("/")[-2]
                    state.actions_log.append(("reset_enb", enb_id))
                    self._send_json(200, 0, "ok", {"enb_id": enb_id, "reset": True})
                elif path.startswith("/api/v1/enbs/") and path.endswith("/disconnect"):
                    enb_id = path.split("/")[-2]
                    state.actions_log.append(("disconnect_enb", enb_id))
                    self._send_json(
                        200,
                        0,
                        "ok",
                        {"enb_id": enb_id, "mode": body.get("mode", "abort")},
                    )
                elif path.startswith("/api/v1/ues/") and path.endswith("/paging"):
                    imsi = path.split("/")[-2]
                    state.actions_log.append(("paging", imsi))
                    self._send_json(200, 0, "ok", {"imsi": imsi, "paged": True})
                elif path.startswith("/api/v1/ues/") and path.endswith("/detach"):
                    imsi = path.split("/")[-2]
                    state.actions_log.append(("detach", imsi))
                    self._send_json(
                        200,
                        0,
                        "ok",
                        {"imsi": imsi, "cause": body.get("cause")},
                    )
                elif path.startswith("/api/v1/ues/") and path.endswith("/release-context"):
                    imsi = path.split("/")[-2]
                    state.actions_log.append(("release_context", imsi))
                    if imsi in state.ues:
                        state.ues[imsi]["emm_state"] = "registered_idle"
                    self._send_json(200, 0, "ok", {"imsi": imsi, "released": True})
                elif path.startswith("/api/v1/ues/") and path.endswith("/bearers"):
                    imsi = path.split("/")[-2]
                    state.actions_log.append(("create_bearer", imsi))
                    self._send_json(200, 0, "ok", {"imsi": imsi, "ebi": 6, "qci": body.get("qci", 1)})
                elif path == "/api/v1/faults":
                    rule_id = body["id"]
                    state.faults[rule_id] = body
                    self._send_json(200, 0, "ok", body)
                elif path == "/api/v1/traffic/flows":
                    fid = state.next_flow_id
                    state.next_flow_id += 1
                    rate_mbps = float(body.get("rate_mbps", 100.0))
                    flow = {
                        "flow_id": fid,
                        "imsi": body.get("imsi"),
                        "ebi": body.get("ebi", 5),
                        "active": True,
                        "tx_packets": 10000,
                        "tx_bytes": 13_600_000,
                        "rx_packets": 9995,
                        "rx_bytes": 13_593_200,
                        "lost_packets": 5,
                        "out_of_order_packets": 0,
                        "duplicate_packets": 0,
                        "dl_bps": rate_mbps * 1_000_000.0,
                        "ul_bps": (rate_mbps * 0.25) * 1_000_000.0,
                        "avg_rtt_us": 4200.0,
                        "tunnel_switches": 1,
                    }
                    state.flows[str(fid)] = flow
                    self._send_json(200, 0, "ok", flow)
                elif path == "/api/v1/pcap/sessions":
                    sid = f"pcap-{state.next_pcap_id}"
                    state.next_pcap_id += 1
                    session = {
                        "id": sid,
                        "name": body.get("name", f"{sid}.pcapng"),
                        "gtpu_mode": body.get("gtpu_mode"),
                        "active": True,
                        "packets_written": 42,
                        "bytes_written": 4096,
                    }
                    state.pcaps[sid] = session
                    self._send_json(200, 0, "ok", session)
                elif path.startswith("/api/v1/pcap/sessions/") and path.endswith("/stop"):
                    sid = path.split("/")[-2]
                    if sid not in state.pcaps:
                        self._send_json(404, 404, "pcap session not found", None)
                        return
                    state.pcaps[sid]["active"] = False
                    self._send_json(200, 0, "ok", state.pcaps[sid])
                else:
                    self._send_json(404, 404, f"unknown POST {path}", None)

            def do_DELETE(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                path = urlparse(self.path).path
                if path.startswith("/api/v1/subscribers/"):
                    imsi = path.split("/")[-1]
                    state.subscribers.pop(imsi, None)
                    self._send_json(200, 0, "ok", {"deleted": imsi})
                elif path == "/api/v1/faults":
                    state.faults.clear()
                    self._send_json(200, 0, "ok", {"cleared": True})
                elif path.startswith("/api/v1/faults/"):
                    rule_id = path.split("/")[-1]
                    state.faults.pop(rule_id, None)
                    self._send_json(200, 0, "ok", {"deleted": rule_id})
                elif path.startswith("/api/v1/traffic/flows/"):
                    fid = path.split("/")[-1]
                    flow = state.flows.get(fid)
                    if not flow:
                        self._send_json(404, 404, "flow not found", None)
                        return
                    flow["active"] = False
                    self._send_json(200, 0, "ok", flow)
                elif "/bearers/" in path and path.startswith("/api/v1/ues/"):
                    parts = path.split("/")
                    self._send_json(200, 0, "ok", {"imsi": parts[4], "ebi": int(parts[6])})
                else:
                    self._send_json(404, 404, f"unknown DELETE {path}", None)

        self._http_server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        http_port = self._http_server.server_address[1]
        self.base_url = f"http://127.0.0.1:{http_port}"
        self._http_thread = threading.Thread(
            target=self._http_server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._http_thread.start()

        def ws_handler(websocket: Any) -> None:
            with state.lock:
                state.ws_clients.append(websocket)
            try:
                for _ in websocket:
                    pass
            except Exception:
                pass
            finally:
                with state.lock:
                    if websocket in state.ws_clients:
                        state.ws_clients.remove(websocket)

        self._ws_server = ws_serve(ws_handler, "127.0.0.1", 0)
        ws_port = self._ws_server.socket.getsockname()[1]
        self.ws_url = f"ws://127.0.0.1:{ws_port}/api/v1/ws/events"
        self._ws_thread = threading.Thread(target=self._ws_server.serve_forever, daemon=True)
        self._ws_thread.start()
        return self

    def stop(self) -> None:
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()
        if self._ws_server is not None:
            self._ws_server.shutdown()
        if self._http_thread is not None:
            self._http_thread.join(timeout=2.0)
        if self._ws_thread is not None:
            self._ws_thread.join(timeout=2.0)


@pytest.fixture()
def mock_mme_server() -> Iterator[_LocalMockMmeServer]:
    server = _LocalMockMmeServer().start()
    yield server
    server.stop()


@pytest.fixture()
def unit_client(mock_mme_server: _LocalMockMmeServer) -> Iterator[MmeClient]:
    client = MmeClient(
        base_url=mock_mme_server.base_url,
        ws_url=mock_mme_server.ws_url,
        api_token="unit-secret-token",
        timeout=5.0,
    )
    yield client
    client.close()


@pytest.mark.unit
def test_mme_client_rest_endpoints_end_to_end(
    unit_client: MmeClient,
    mock_mme_server: _LocalMockMmeServer,
    tmp_path: Path,
) -> None:
    """Verify every MmeClient REST endpoint and error handling against the local mock server."""
    # Health & config
    health = unit_client.health()
    assert health.status == "ok"
    assert health.transport_backend == "userspace-sctp"

    cfg = unit_client.get_config()
    assert cfg["plmn"] == "00101"

    sec = unit_client.update_security(["EEA3", "EEA2"], ["EIA3", "EIA2"])
    assert sec["ciphering_order"] == ["EEA3", "EEA2"]

    # Local HSS CRUD
    subs = unit_client.list_subscribers()
    assert len(subs) == 1
    upserted = unit_client.upsert_subscriber("001010000000002", {"apn": "ims", "allow_endc": False})
    assert upserted["imsi"] == "001010000000002"
    assert len(unit_client.list_subscribers(imsi="001010000000002")) == 1
    unit_client.delete_subscriber("001010000000002")
    assert unit_client.list_subscribers(imsi="001010000000002") == []

    # eNBs
    enbs = unit_client.list_enbs()
    assert len(enbs) == 1
    assert enbs[0].enb_id == "0x00102"
    unit_client.reset_enb("0x00102")
    unit_client.disconnect_enb("0x00102", mode="abort")
    assert ("reset_enb", "0x00102") in mock_mme_server.state.actions_log
    assert ("disconnect_enb", "0x00102") in mock_mme_server.state.actions_log

    # UEs & Active Signaling
    ues = unit_client.list_ues()
    assert len(ues) == 1
    ue_ctx = unit_client.get_ue("001010000000001")
    assert ue_ctx.ue_ip == "10.45.0.2"
    assert ue_ctx.bearers[0].is_endc_sgnb is True

    unit_client.trigger_paging("001010000000001")
    unit_client.trigger_detach("001010000000001", cause=10)
    unit_client.release_context("001010000000001", cause={"RadioNetwork": "user-inactivity"})
    assert unit_client.get_ue("001010000000001").emm_state == "registered_idle"

    # Faults CRUD (including FaultRuleStatus unwrapping)
    rule = FaultRule(
        id="rule-bad-mac",
        enabled=True,
        priority=50,
        hook_point="dl_typed_s1ap",
        matcher=FaultMatcher(imsi="001010000000001", nas_msg_type=0x52, nth_hit=HitRange(**{"from": 1, "to": 1})),
        actions=[{"type": "auth_bad_mac"}],
    )
    created_rule = unit_client.upsert_fault(rule)
    assert created_rule.id == "rule-bad-mac"
    listed_faults = unit_client.list_faults()
    assert len(listed_faults) == 1
    assert listed_faults[0].applied_hits == 1
    disabled = unit_client.set_fault_enabled("rule-bad-mac", False)
    assert disabled.enabled is False
    unit_client.delete_fault("rule-bad-mac")
    assert unit_client.list_faults() == []
    unit_client.upsert_fault(rule)
    unit_client.clear_faults()
    assert unit_client.list_faults() == []

    # Traffic flows
    flow = unit_client.start_traffic_flow(imsi="001010000000001", ebi=5, rate_mbps=800.0)
    assert flow.avg_dl_mbps == pytest.approx(800.0)
    sampled = unit_client.sample_traffic_stats(flow.flow_id, duration_sec=0.01)
    assert sampled.tunnel_switch_count == 1
    stopped = unit_client.stop_traffic_flow(flow.flow_id)
    assert stopped.active is False

    # PCAP sessions + download
    pcap = unit_client.start_pcap_session("unit_test.pcapng", gtpu_mode="control_only")
    assert pcap.active is True
    stopped_pcap = unit_client.stop_pcap_session(pcap.session_id)
    assert stopped_pcap.active is False
    dest = unit_client.download_pcap(pcap.session_id, tmp_path / "downloaded.pcapng")
    assert dest.read_bytes()[:4] == struct.pack("<I", 0x0A0D0D0A)

    # Error handling (HTTP 404 & envelope code != 0)
    with pytest.raises(MmeApiError) as exc_404:
        unit_client.get_ue("999999999999999")
    assert exc_404.value.status_code == 404

    with pytest.raises(MmeApiError) as exc_env:
        unit_client._request("GET", "/api/v1/error-envelope")
    assert exc_env.value.api_code == 1001


@pytest.mark.unit
def test_event_capture_websocket_streaming_and_assertions(
    unit_client: MmeClient,
    mock_mme_server: _LocalMockMmeServer,
) -> None:
    """Verify EventCapture streams live WebSocket events and resolves wait_for_* assertions."""
    imsi = "001010000000001"

    def _emit_events() -> None:
        time.sleep(0.05)
        # Unrelated IMSI should be filtered out
        mock_mme_server.state.publish_event(
            {
                "imsi": "001010000000999",
                "s1ap_procedure": "InitialContextSetupResponse",
                "summary": "other UE",
            }
        )
        mock_mme_server.state.publish_event(
            {
                "imsi": imsi,
                "direction": "UL",
                "s1ap_procedure": "InitialContextSetupResponse",
                "s1ap_pdu_type": "SuccessfulOutcome",
                "summary": "ICS complete",
            }
        )
        mock_mme_server.state.publish_event(
            {
                "imsi": imsi,
                "direction": "UL",
                "layer": "S1AP+NAS",
                "s1ap_procedure": "UplinkNASTransport",
                "nas_msg": "AttachComplete",
                "summary": "UE attach complete",
            }
        )
        mock_mme_server.state.publish_event(
            {
                "imsi": imsi,
                "direction": "UL",
                "s1ap_procedure": "E-RABModificationIndication",
                "s1ap_pdu_type": "InitiatingMessage",
                "summary": "E-RAB 5 switched to SgNB 192.168.10.52 TEID=0x00ab12cd",
            }
        )

    with unit_client.capture_events(imsi=imsi, topics=["signaling", "fault"]) as events:
        emitter = threading.Thread(target=_emit_events, daemon=True)
        emitter.start()

        ics = events.wait_for_s1ap("InitialContextSetupResponse", timeout=5.0)
        assert ics.imsi == imsi
        attach = events.wait_for_nas("AttachComplete", timeout=5.0)
        assert attach.nas_msg == "AttachComplete"
        mod = events.wait_for_s1ap("E-RABModificationIndication", timeout=5.0)
        assert "SgNB" in mod["summary"]

        custom = events.wait_for_event(lambda e: "0x00ab12cd" in e.summary, timeout=2.0)
        assert custom.seq == mod.seq

        with pytest.raises(EventTimeoutError):
            events.wait_for_s1ap("NonExistentProcedure", timeout=0.2)

        emitter.join(timeout=2.0)
        captured = events.all_events()
        assert len(captured) == 3
        assert all(ev.imsi == imsi for ev in captured)


@pytest.mark.unit
def test_ue_controller_drivers_mock_adb_at() -> None:
    """Verify MockUeController, AdbUeController, AtModemUeController, and factory helper."""
    # 1. Mock driver with callbacks
    callback_log: list[str] = []
    mock_ue = MockUeController(
        "001010000000001",
        simulated_ip="10.45.0.77",
        attach_delay_sec=0.0,
        on_enable_airplane=lambda u: callback_log.append(f"off:{u.imsi}"),
        on_disable_airplane=lambda u: (
            callback_log.append(f"on:{u.imsi}"),
            setattr(u, "registered", True),
            setattr(u, "ip_address", u.simulated_ip),
        ),
    )
    mock_ue.enable_airplane_mode()
    assert mock_ue.get_ip() is None
    mock_ue.disable_airplane_mode()
    assert mock_ue.wait_registered(timeout=1.0) is True
    assert mock_ue.get_ip() == "10.45.0.77"
    assert mock_ue.get_radio_snapshot()["registered"] is True
    assert callback_log == ["off:001010000000001", "on:001010000000001"]

    # 2. ADB driver with fake subprocess runner
    adb_invocations: list[list[str]] = []

    def fake_adb_runner(cmd: Sequence[str], timeout: float) -> subprocess.CompletedProcess[str]:
        args = list(cmd)
        adb_invocations.append(args)
        if "dumpsys" in args:
            stdout = "mDataRegState=0 mVoiceRegState=0 nrState=CONNECTED isEndcAvailable=true\n"
        elif "ip" in args:
            stdout = (
                "1: lo: <LOOPBACK,UP>\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "12: rmnet_data0: <UP,LOWER_UP>\n"
                "    inet 10.45.0.15/24 scope global rmnet_data0\n"
            )
        else:
            stdout = ""
        return subprocess.CompletedProcess(args=args, returncode=0, stdout=stdout, stderr="")

    adb_ue = AdbUeController(
        "001010000000001",
        serial="R5CT123456",
        cmd_runner=fake_adb_runner,
    )
    adb_ue.enable_airplane_mode()
    adb_ue.disable_airplane_mode()
    assert adb_ue.wait_registered(timeout=1.0) is True
    assert adb_ue.get_ip() == "10.45.0.15"
    snap = adb_ue.get_radio_snapshot()
    assert snap["nr_state"] == "CONNECTED"
    assert snap["endc_available"] is True
    assert adb_invocations[0] == [
        "adb", "-s", "R5CT123456", "shell", "cmd", "connectivity", "airplane-mode", "enable"
    ]
    assert adb_invocations[1] == [
        "adb", "-s", "R5CT123456", "shell", "cmd", "connectivity", "airplane-mode", "disable"
    ]

    # 3. AT Modem driver with fake serial connection
    class _FakeSerial:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs
            self.written: list[str] = []
            self._rx_queue: list[bytes] = []
            self.closed = False

        def write(self, data: bytes) -> int:
            cmd = data.decode("ascii").strip()
            self.written.append(cmd)
            if cmd in ("AT+CFUN=0", "AT+CFUN=1"):
                self._rx_queue.extend([b"OK\r\n"])
            elif cmd == "AT+CEREG?":
                self._rx_queue.extend([b"+CEREG: 0,1\r\n", b"OK\r\n"])
            elif cmd == "AT+CGPADDR":
                self._rx_queue.extend([b'+CGPADDR: 1,"10.45.0.88"\r\n', b"OK\r\n"])
            elif cmd == 'AT+QENG="servingcell"':
                self._rx_queue.extend(
                    [
                        b'+QENG: "servingcell","NOCONN"\r\n',
                        b'+QENG: "LTE","FDD",001,01,1A2B,12,1850,3,5,5,1,-82,-7,-52,18\r\n',
                        b'+QENG: "NR5G-NSA",001,01,500,-79,22,-10\r\n',
                        b"OK\r\n",
                    ]
                )
            else:
                self._rx_queue.extend([b"OK\r\n"])
            return len(data)

        def readline(self) -> bytes:
            return self._rx_queue.pop(0) if self._rx_queue else b""

        def close(self) -> None:
            self.closed = True

    fake_port = _FakeSerial()
    at_ue = AtModemUeController(
        "001010000000001",
        port="COM9",
        serial_factory=lambda **kw: fake_port,
    )
    at_ue.enable_airplane_mode()
    at_ue.disable_airplane_mode()
    assert at_ue.wait_registered(timeout=1.0) is True
    assert at_ue.get_ip() == "10.45.0.88"
    at_snap = at_ue.get_radio_snapshot()
    assert at_snap["registered"] is True
    assert at_snap["nr5g_nsa_connected"] is True
    at_ue.close()
    assert fake_port.closed is True

    # 4. Factory helper
    assert isinstance(create_ue_controller({"driver": "mock", "imsi": "001010000000001"}), MockUeController)
    assert isinstance(create_ue_controller({"driver": "adb", "imsi": "001010000000001"}), AdbUeController)
    assert isinstance(create_ue_controller({"driver": "at", "imsi": "001010000000001"}), AtModemUeController)
    with pytest.raises(ValueError):
        create_ue_controller({"driver": "invalid"})


@pytest.mark.unit
def test_traffic_validator_kpis_and_run_and_validate(unit_client: MmeClient) -> None:
    """Verify TrafficValidator passes healthy stats and rejects violated KPI thresholds."""
    good_stats = FlowStats(
        flow_id=1,
        tx_packets=10000,
        rx_packets=9980,
        lost_packets=20,
        dl_bps=820_000_000,
        ul_bps=120_000_000,
        avg_rtt_us=12_500.0,
        tunnel_switches=1,
    )
    TrafficValidator.assert_endc_hot_switch(
        good_stats,
        min_dl_mbps=720.0,
        max_loss_ratio=0.01,
        max_rtt_ms=20.0,
        min_tunnel_switches=1,
    )
    TrafficValidator.assert_stats(
        good_stats,
        min_ul_mbps=100.0,
        min_rx_packets=9000,
    )

    bad_stats = FlowStats(
        flow_id=2,
        tx_packets=1000,
        rx_packets=900,
        lost_packets=100,
        dl_bps=50_000_000,
        ul_bps=5_000_000,
        avg_rtt_us=120_000.0,
        tunnel_switches=0,
    )
    with pytest.raises(TrafficValidationError) as err:
        TrafficValidator.assert_endc_hot_switch(
            bad_stats,
            min_dl_mbps=720.0,
            max_loss_ratio=0.01,
            max_rtt_ms=50.0,
            min_tunnel_switches=1,
        )
    msg = str(err.value)
    assert "DL throughput" in msg
    assert "Packet loss ratio" in msg
    assert "Average RTT" in msg
    assert "tunnel switches" in msg

    # End-to-end run_and_validate against mock REST server
    live_stats = TrafficValidator.run_and_validate(
        unit_client,
        imsi="001010000000001",
        ebi=5,
        duration_sec=0.01,
        rate_mbps=200.0,
        expectations=TrafficExpectations(
            min_dl_mbps=180.0,
            max_loss_ratio=0.01,
            max_rtt_ms=20.0,
            min_tunnel_switches=1,
        ),
    )
    assert live_stats.avg_dl_mbps == pytest.approx(200.0)


@pytest.mark.unit
def test_artifact_collector_archives_on_failure_only(
    unit_client: MmeClient,
    mock_mme_server: _LocalMockMmeServer,
    tmp_path: Path,
) -> None:
    """Verify ArtifactCollector downloads PCAPNG + events + UE snapshot automatically on failure."""
    collector = ArtifactCollector(
        unit_client,
        reports_dir=tmp_path / "reports",
        gtpu_pcap_mode="control_only",
        run_tshark_check=False,
    )
    ue = MockUeController("001010000000001", attach_delay_sec=0.0)
    ue.disable_airplane_mode()

    # Passing test -> session stopped, no failure artifact directory created
    pass_session = collector.start_session("cases/test_pass.py::test_ok")
    pass_art = collector.stop_and_collect(
        "cases/test_pass.py::test_ok",
        pass_session,
        failed=False,
        ue=ue,
    )
    assert pass_art.artifact_dir is None
    assert pass_art.pcap_path is None

    # Failing test -> PCAPNG, signaling_events.json, and ue_radio_snapshot.json archived
    unit_client.reset_recorded_events()
    fail_session = collector.start_session("cases/test_fail.py::test_broken")
    with unit_client.capture_events(imsi="001010000000001") as events:
        mock_mme_server.state.publish_event(
            {
                "imsi": "001010000000001",
                "s1ap_procedure": "AttachReject",
                "nas_msg": "AttachReject",
                "summary": "simulated failure",
            }
        )
        events.wait_for_nas("AttachReject", timeout=5.0)

    fail_art = collector.stop_and_collect(
        "cases/test_fail.py::test_broken",
        fail_session,
        failed=True,
        ue=ue,
    )
    assert fail_art.errors == []
    assert fail_art.pcap_path is not None and fail_art.pcap_path.exists()
    assert fail_art.pcap_path.read_bytes()[:4] == struct.pack("<I", 0x0A0D0D0A)

    assert fail_art.events_path is not None and fail_art.events_path.exists()
    saved_events = json.loads(fail_art.events_path.read_text(encoding="utf-8"))
    assert len(saved_events) == 1
    assert saved_events[0]["nas_msg"] == "AttachReject"

    assert fail_art.ue_snapshot_path is not None and fail_art.ue_snapshot_path.exists()
    saved_snap = json.loads(fail_art.ue_snapshot_path.read_text(encoding="utf-8"))
    assert saved_snap["imsi"] == "001010000000001"
    assert saved_snap["registered"] is True

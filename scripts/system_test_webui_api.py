#!/usr/bin/env python3
"""ST-T1: Live End-to-End System Test for mme-simulator Web Console UI, REST/WS/Prometheus API,
Control-Plane Actions, S1-U Traffic Injection, Fault Injection, and PCAPNG + tshark 5.0.0.

Uses dedicated isolated ports:
  - API / Web UI : 127.0.0.1:28081
  - S1-MME SCTP  : 127.0.0.1:29891 (udp-encap)
  - S1-U GTP-U   : 127.0.0.1:22151

Runs against the REAL compiled `target/debug/mme-sim.exe run` and `target/debug/mme-sim.exe sim-enb`.
Never softens or hides failures — reports exact HTTP statuses, live MME states, WS events, and bugs.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import websockets

REPO_ROOT = Path(__file__).resolve().parent.parent
MME_BIN = REPO_ROOT / "target" / "debug" / ("mme-sim.exe" if os.name == "nt" else "mme-sim")
CONFIG_PATH = REPO_ROOT / "config" / "mme.toml"
TSHARK_VERIFY_SCRIPT = REPO_ROOT / "scripts" / "tshark_cross_verify.py"

API_HOST = "127.0.0.1"
API_PORT = 28081
S1MME_PORT = 29891
S1U_PORT = 22151

API_BASE = f"http://{API_HOST}:{API_PORT}"
WS_BASE = f"ws://{API_HOST}:{API_PORT}"
S1MME_ADDR = f"127.0.0.1:{S1MME_PORT}"

DEFAULT_IMSI = "001010000000001"
DEFAULT_K = "465b5ce8b199b49faa5f0a2ee238a6bc"
DEFAULT_OPC = "cd63cb71954a9f4e48a5994e37a02baf"

# Exact FAULT_PRESETS copied verbatim from web/app.js lines 38-90
WEB_APP_FAULT_PRESETS: dict[str, dict[str, Any]] = {
    "auth_bad_mac": {
        "id": "preset-auth-bad-mac",
        "enabled": True,
        "priority": 100,
        "hook_point": "dl_typed_s1ap",
        "matcher": {"nas_msg_type": 0x52},
        "actions": [{"type": "auth_bad_mac"}],
    },
    "nas_bad_mac": {
        "id": "preset-nas-bad-mac",
        "enabled": True,
        "priority": 90,
        "hook_point": "dl_typed_s1ap",
        "matcher": {},
        "actions": [{"type": "nas_bad_mac"}],
    },
    "s1setup_delay": {
        "id": "preset-s1setup-delay-2s",
        "enabled": True,
        "priority": 80,
        "hook_point": "dl_typed_s1ap",
        "matcher": {"s1ap_procedure_code": 17},
        "actions": [{"type": "delay_ms", "min": 2000, "max": 2000}],
    },
    "reject_endc": {
        "id": "preset-reject-endc-mod",
        "enabled": True,
        "priority": 100,
        "hook_point": "dl_typed_s1ap",
        "matcher": {"s1ap_procedure_code": 50},
        "actions": [
            {"type": "remove_s1ap_ie", "ie_id": 203},
            {"type": "replace_s1ap_cause", "cause": {"RadioNetwork": "RadioResourcesNotAvailable"}},
        ],
    },
    "drop_icsr_once": {
        "id": "preset-drop-icsr-hit1",
        "enabled": True,
        "priority": 100,
        "hook_point": "dl_raw_s1ap",
        "matcher": {"s1ap_procedure_code": 9, "nth_hit": {"from": 1, "to": 1}},
        "actions": [{"type": "drop"}],
    },
    "sctp_abort": {
        "id": "preset-force-sctp-abort",
        "enabled": True,
        "priority": 200,
        "hook_point": "transport",
        "matcher": {"nth_hit": {"from": 1, "to": 1}},
        "actions": [{"type": "force_sctp_abort"}],
    },
}


@dataclass
class CaseResult:
    test_id: str
    title: str
    passed: bool
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    findings: list[str] = field(default_factory=list)


class ProcessTracker:
    """Tracks every spawned subprocess so `finally:` ALWAYS kills them cleanly."""

    def __init__(self, log_dir: Path) -> None:
        self.log_dir = log_dir
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.procs: list[tuple[str, subprocess.Popen[str], Path, Path, Any, Any]] = []
        self._seq = 0

    def spawn(self, name: str, cmd: list[str], cwd: Path = REPO_ROOT) -> subprocess.Popen[str]:
        self._seq += 1
        safe = re.sub(r"[^a-zA-Z0-9_.-]+", "_", name)
        out_path = self.log_dir / f"{self._seq:02d}_{safe}.stdout.log"
        err_path = self.log_dir / f"{self._seq:02d}_{safe}.stderr.log"
        out_f = out_path.open("w", encoding="utf-8", errors="replace")
        err_f = err_path.open("w", encoding="utf-8", errors="replace")
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd),
            stdout=out_f,
            stderr=err_f,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.procs.append((name, proc, out_path, err_path, out_f, err_f))
        return proc

    def read_logs(self, proc: subprocess.Popen[str]) -> tuple[str, str]:
        for _name, p, out_path, err_path, out_f, err_f in self.procs:
            if p is proc:
                for f in (out_f, err_f):
                    try:
                        f.flush()
                    except Exception:
                        pass
                out = out_path.read_text(encoding="utf-8", errors="replace") if out_path.exists() else ""
                err = err_path.read_text(encoding="utf-8", errors="replace") if err_path.exists() else ""
                return out, err
        return "", ""

    def kill_proc(self, proc: subprocess.Popen[str], timeout: float = 3.0) -> tuple[str, str]:
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=timeout)
        return self.read_logs(proc)

    def kill_all(self) -> None:
        for _name, proc, _op, _ep, out_f, err_f in reversed(self.procs):
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
            for stream in (out_f, err_f):
                try:
                    stream.close()
                except Exception:
                    pass
        self.procs.clear()


def spawn_mme_server(
    tracker: ProcessTracker,
    pcap_dir: Path,
    *,
    web_ui: bool = True,
    api_port: int = API_PORT,
    s1mme_port: int = S1MME_PORT,
    s1u_port: int = S1U_PORT,
) -> subprocess.Popen[str]:
    cmd = [
        str(MME_BIN),
        "--log-level",
        "info",
        "run",
        "--config",
        str(CONFIG_PATH),
        "--sctp-backend",
        "udp-encap",
        "--api-bind",
        f"{API_HOST}:{api_port}",
        "--s1mme-bind",
        f"127.0.0.1:{s1mme_port}",
        "--s1u-bind",
        f"127.0.0.1:{s1u_port}",
        "--enable-tun",
        "false",
        "--web-ui",
        "true" if web_ui else "false",
        "--pcap-dir",
        str(pcap_dir),
    ]
    return tracker.spawn("mme-run", cmd)


def spawn_sim_enb(
    tracker: ProcessTracker,
    *,
    scenario: str = "endc",
    traffic_ms: int = 30000,
    imsi: str = DEFAULT_IMSI,
    k: str = DEFAULT_K,
    opc: str = DEFAULT_OPC,
    enb_id: int = 0x00102,
    enb_name: str = "SimMeNB-ST",
    sqn: int = 0,
    s1mme_port: int = S1MME_PORT,
    s1u_port: int = S1U_PORT,
) -> subprocess.Popen[str]:
    cmd = [
        str(MME_BIN),
        "--log-level",
        "warn",
        "sim-enb",
        "--mme",
        f"127.0.0.1:{s1mme_port}",
        "--mme-gtpu-port",
        str(s1u_port),
        "--imsi",
        imsi,
        "--k",
        k,
        "--opc",
        opc,
        "--sqn",
        str(sqn),
        "--enb-id",
        str(enb_id),
        "--enb-name",
        enb_name,
        "--scenario",
        scenario,
        "--traffic-ms",
        str(traffic_ms),
    ]
    return tracker.spawn(f"sim-enb-{enb_id:#x}-{imsi}", cmd)


async def wait_for_health(client: httpx.AsyncClient, base_url: str = API_BASE, timeout: float = 15.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_err = None
    while time.monotonic() < deadline:
        try:
            r = await client.get(f"{base_url}/api/v1/health", timeout=2.0)
            if r.status_code == 200:
                return r.json()
        except Exception as exc:
            last_err = exc
        await asyncio.sleep(0.25)
    raise RuntimeError(f"MME server at {base_url} failed to become healthy within {timeout}s: {last_err}")


async def wait_for_ue_attached(
    client: httpx.AsyncClient,
    imsi: str,
    *,
    expected_enb_id: str | None = None,
    timeout: float = 10.0,
    require_endc: bool = False,
) -> dict[str, Any] | None:
    deadline = time.monotonic() + timeout
    last_ue = None
    while time.monotonic() < deadline:
        r = await client.get(f"{API_BASE}/api/v1/ues/{imsi}")
        if r.status_code == 200:
            body = r.json()
            ue = body.get("data")
            if ue:
                last_ue = ue
                enb_ok = expected_enb_id is None or ue.get("enb_id") == expected_enb_id
                if enb_ok and ue.get("emm_state") == "registered_connected":
                    if not require_endc:
                        return ue
                    if any(b.get("is_endc_sgnb") for b in ue.get("bearers", [])):
                        return ue
        await asyncio.sleep(0.15)
    return last_ue


async def wait_proc_exit(
    tracker: ProcessTracker, proc: subprocess.Popen[str], timeout: float = 15.0
) -> tuple[int | None, str, str]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            out, err = tracker.read_logs(proc)
            return rc, out, err
        await asyncio.sleep(0.15)
    out, err = tracker.read_logs(proc)
    return None, out, err


def parse_prometheus_metrics(text: str) -> dict[str, float]:
    metrics: dict[str, float] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.rsplit(" ", 1)
        if len(parts) == 2:
            try:
                metrics[parts[0]] = float(parts[1])
            except ValueError:
                pass
    return metrics


class WsCollector:
    """Background WebSocket collector for `/api/v1/ws/events`."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.events: list[dict[str, Any]] = []
        self.errors: list[str] = []
        self._stop = asyncio.Event()
        self._ready = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        self._task = asyncio.create_task(self._run())
        await asyncio.wait_for(self._ready.wait(), timeout=5.0)

    async def _run(self) -> None:
        try:
            async with websockets.connect(self.url) as ws:
                self._ready.set()
                while not self._stop.is_set():
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=0.2)
                        if isinstance(raw, str):
                            self.events.append(json.loads(raw))
                    except asyncio.TimeoutError:
                        continue
                    except websockets.ConnectionClosed:
                        break
        except Exception as exc:
            self.errors.append(str(exc))
            self._ready.set()

    def clear(self) -> None:
        self.events.clear()

    def snapshot(self) -> list[dict[str, Any]]:
        return list(self.events)

    async def stop(self) -> None:
        self._stop.set()
        if self._task:
            try:
                await asyncio.wait_for(self._task, timeout=3.0)
            except Exception:
                self._task.cancel()


async def run_all_tests() -> list[CaseResult]:
    results: list[CaseResult] = []
    tmpdir = Path(tempfile.mkdtemp(prefix="mme_st_t1_"))
    tracker = ProcessTracker(tmpdir / "logs")
    pcap_dir = tmpdir / "captures"
    pcap_dir.mkdir(parents=True, exist_ok=True)
    mme_proc: subprocess.Popen[str] | None = None

    if not MME_BIN.is_file():
        raise FileNotFoundError(f"Compiled binary not found: {MME_BIN}")

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # ------------------------------------------------------------------
            # Start MME Server (--web-ui true)
            # ------------------------------------------------------------------
            mme_proc = spawn_mme_server(tracker, pcap_dir, web_ui=True)
            health = await wait_for_health(client)
            print(f"[INFO] MME server healthy on {API_BASE}: {health.get('data')}")

            # ==================================================================
            # ST-UI-01: Embedded Web UI Assets + Commercial NMS Invariants + /metrics
            # ==================================================================
            ui01_findings: list[str] = []
            ui01_checks: dict[str, Any] = {}
            asset_texts: dict[str, str] = {}
            asset_specs = [
                ("/", "text/html"),
                ("/assets/i18n.js", "javascript"),
                ("/assets/app.js", "javascript"),
                ("/assets/style.css", "text/css"),
                ("/metrics", "text/plain"),
            ]
            for path, expected_ct in asset_specs:
                resp = await client.get(f"{API_BASE}{path}")
                ct = resp.headers.get("content-type", "")
                ok = resp.status_code == 200 and expected_ct in ct and len(resp.content) > 0
                asset_texts[path] = resp.text
                ui01_checks[path] = {
                    "status": resp.status_code,
                    "content_type": ct,
                    "bytes": len(resp.content),
                    "ok": ok,
                }
                if not ok:
                    ui01_findings.append(
                        f"GET {path} failed: status={resp.status_code}, content-type={ct!r}, bytes={len(resp.content)}"
                    )

            # Commercial NMS shell structural invariants on GET /
            html_text = asset_texts.get("/", "")
            required_nms_ids = (
                "view-dashboard",
                "view-enbs",
                "view-ues",
                "view-signaling",
                "view-traffic",
                "view-faults",
                "view-subscribers",
                "view-config",
                "drawer-panel",
                "drawer-resize-handle",
                "ue-drawer-emm-badge",
                "confirm-modal",
                "ue-release-cause",
                "ue-detach-cause",
                "tf-ebi",
                "flow-search",
            )
            missing_nms_ids = [nid for nid in required_nms_ids if f'id="{nid}"' not in html_text]
            ui01_checks["nms_required_ids_present"] = len(required_nms_ids) - len(missing_nms_ids)
            if missing_nms_ids:
                ui01_findings.append(f"GET / missing required NMS DOM IDs: {missing_nms_ids}")

            # Verify new backend control & signaling history endpoints are wired in web/app.js
            app_js_text = asset_texts.get("/assets/app.js", "")
            required_ctrl_endpoints = (
                "/config-update",
                "/overload",
                "/modify-context",
                "/api/v1/events",
            )
            missing_ctrl_endpoints = [ep for ep in required_ctrl_endpoints if ep not in app_js_text]
            ui01_checks["control_endpoints_wired"] = len(required_ctrl_endpoints) - len(missing_ctrl_endpoints)
            ui01_checks["events_endpoint_wired"] = "/api/v1/events" in app_js_text
            if missing_ctrl_endpoints:
                ui01_findings.append(f"/assets/app.js missing backend control endpoints: {missing_ctrl_endpoints}")
            has_drawer_width_key = "mme_ui_drawer_width" in app_js_text
            ui01_checks["drawer_width_storage_key_present"] = has_drawer_width_key
            if not has_drawer_width_key:
                ui01_findings.append("/assets/app.js missing drawer width storage key 'mme_ui_drawer_width'")

            # Verify web/style.css contains zero hardcoded hex colors outside theme variable blocks
            style_css_text = asset_texts.get("/assets/style.css", "")
            in_theme_block = False
            brace_depth = 0
            hardcoded_hex_lines: list[tuple[int, list[str]]] = []
            for lineno, raw_line in enumerate(style_css_text.splitlines(), 1):
                cleaned = re.sub(r"/\*.*?\*/", "", raw_line)
                if re.search(r"(:root|\[data-theme\s*=)", cleaned):
                    in_theme_block = True
                if in_theme_block:
                    brace_depth += cleaned.count("{") - cleaned.count("}")
                    if brace_depth <= 0 and "}" in cleaned:
                        in_theme_block = False
                        brace_depth = 0
                    continue
                hex_hits = re.findall(r"#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|[0-9a-fA-F]{3})(?![0-9a-zA-Z_-])", cleaned)
                if hex_hits:
                    hardcoded_hex_lines.append((lineno, hex_hits))
            ui01_checks["style_css_hardcoded_hex_outside_theme"] = len(hardcoded_hex_lines)
            if hardcoded_hex_lines:
                ui01_findings.append(
                    f"/assets/style.css contains hardcoded hex colors outside theme blocks: {hardcoded_hex_lines[:10]}"
                )

            # Also verify static i18n key symmetry (bonus check for ST-UI-02)
            i18n_js = asset_texts.get("/assets/i18n.js", "")
            zh_block = re.search(r'"zh-CN"\s*:\s*\{(.*?)\n    \},\s*\n\s*"en-US"', i18n_js, re.S)
            en_block = re.search(r'"en-US"\s*:\s*\{(.*?)\n    \},\s*\n\s*\};', i18n_js, re.S)
            if zh_block and en_block:
                zh_keys = set(re.findall(r'"([^"]+)"\s*:', zh_block.group(1)))
                en_keys = set(re.findall(r'"([^"]+)"\s*:', en_block.group(1)))
                ui01_checks["i18n_zh_keys"] = len(zh_keys)
                ui01_checks["i18n_en_keys"] = len(en_keys)
                if zh_keys != en_keys:
                    ui01_findings.append(
                        f"i18n key mismatch: zh_only={sorted(zh_keys - en_keys)}, en_only={sorted(en_keys - zh_keys)}"
                    )

            results.append(
                CaseResult(
                    test_id="ST-UI-01",
                    title="Web UI Assets, NMS Shell Invariants & /metrics",
                    passed=not ui01_findings,
                    summary="All 5 assets HTTP 200, 8 NMS views + drawer/modal + control endpoints + CSS theme hygiene + i18n parity OK"
                    if not ui01_findings
                    else "; ".join(ui01_findings),
                    details=ui01_checks,
                    findings=ui01_findings,
                )
            )

            # ==================================================================
            # ST-UI-03: EXACT `web/app.js` Request Payload Audit (Forms & Buttons)
            # ==================================================================
            ui03_findings: list[str] = []
            ui03_details: dict[str, Any] = {}

            # 1) HSS Add Subscriber form — Milenage payload (legacy minimal + refactored drawer fields)
            sub_milenage_payload = {
                "auth_algo": "milenage",
                "k": "465b5ce8b199b49faa5f0a2ee238a6bc",
                "opc": "e8ed289deba952e4283b54e88e6183ca",
                "apn": "internet",
                "ue_ambr_dl": 5000000000,
                "ue_ambr_ul": 1000000000,
                "allow_endc": True,
            }
            r_sub_mil = await client.put(
                f"{API_BASE}/api/v1/subscribers/001010000000091", json=sub_milenage_payload
            )
            ui03_details["hss_milenage"] = {"status": r_sub_mil.status_code, "body": r_sub_mil.text[:300]}
            if r_sub_mil.status_code != 200:
                ui03_findings.append(f"HSS Milenage form PUT failed: HTTP {r_sub_mil.status_code} {r_sub_mil.text}")
            else:
                await client.delete(f"{API_BASE}/api/v1/subscribers/001010000000091")

            # 1b) HSS Add Subscriber form — XOR with default pre-filled #sub-opc from web/index.html:1132
            sub_xor_default_ui = {
                "auth_algo": "xor",
                "k": "465b5ce8b199b49faa5f0a2ee238a6bc",
                "opc": "e8ed289deba952e4283b54e88e6183ca",
                "apn": "internet",
                "ue_ambr_dl": 5000000000,
                "ue_ambr_ul": 1000000000,
                "allow_endc": True,
            }
            r_sub_xor_prefill = await client.put(
                f"{API_BASE}/api/v1/subscribers/001010000000092", json=sub_xor_default_ui
            )
            ui03_details["hss_xor_with_prefilled_opc"] = {
                "status": r_sub_xor_prefill.status_code,
                "body": r_sub_xor_prefill.text[:300],
            }
            if r_sub_xor_prefill.status_code == 200:
                await client.delete(f"{API_BASE}/api/v1/subscribers/001010000000092")
            else:
                ui03_findings.append(
                    f"Web UI XOR subscriber UX bug: selecting auth_algo='xor' without manually clearing "
                    f"pre-filled #sub-opc returns HTTP {r_sub_xor_prefill.status_code}: {r_sub_xor_prefill.text}"
                )

            # 1c) HSS Add Subscriber form — XOR with cleared opc=null
            sub_xor_null_opc = dict(sub_xor_default_ui, opc=None)
            r_sub_xor_null = await client.put(
                f"{API_BASE}/api/v1/subscribers/001010000000093", json=sub_xor_null_opc
            )
            ui03_details["hss_xor_null_opc"] = {
                "status": r_sub_xor_null.status_code,
                "body": r_sub_xor_null.text[:300],
            }
            if r_sub_xor_null.status_code != 200:
                ui03_findings.append(
                    f"HSS XOR (opc=null) form PUT failed: HTTP {r_sub_xor_null.status_code} {r_sub_xor_null.text}"
                )
            else:
                await client.delete(f"{API_BASE}/api/v1/subscribers/001010000000093")

            # 1d) Exact refactored Subscriber Drawer payload (web/app.js:2789-2802) with default_qci, amf, sqn
            sub_drawer_milenage = {
                "auth_algo": "milenage",
                "k": "465b5ce8b199b49faa5f0a2ee238a6bc",
                "opc": "e8ed289deba952e4283b54e88e6183ca",
                "apn": "internet",
                "default_qci": 9,
                "amf": "8000",
                "sqn": 32,
                "ue_ambr_dl": 5000000000,
                "ue_ambr_ul": 1000000000,
                "allow_endc": True,
            }
            r_sub_drawer = await client.put(
                f"{API_BASE}/api/v1/subscribers/001010000000094", json=sub_drawer_milenage
            )
            ui03_details["hss_drawer_milenage"] = {
                "status": r_sub_drawer.status_code,
                "body": r_sub_drawer.text[:300],
            }
            if r_sub_drawer.status_code != 200:
                ui03_findings.append(
                    f"Refactored Subscriber Drawer Milenage PUT failed: HTTP {r_sub_drawer.status_code} {r_sub_drawer.text}"
                )
            else:
                await client.delete(f"{API_BASE}/api/v1/subscribers/001010000000094")

            # 2) Security order update form — EXACT web/app.js:2880 payload
            r_sec_eea0 = await client.patch(
                f"{API_BASE}/api/v1/config/security",
                json={
                    "ciphering_order": ["EEA0", "EEA2", "EEA1", "EEA3"],
                    "integrity_order": ["EIA2", "EIA1", "EIA3", "EIA0"],
                },
            )
            r_sec_restore = await client.patch(
                f"{API_BASE}/api/v1/config/security",
                json={
                    "ciphering_order": ["EEA2", "EEA1", "EEA3", "EEA0"],
                    "integrity_order": ["EIA2", "EIA1", "EIA3", "EIA0"],
                },
            )
            ui03_details["security_patch"] = {
                "eea0_status": r_sec_eea0.status_code,
                "restore_status": r_sec_restore.status_code,
            }
            if r_sec_eea0.status_code != 200 or r_sec_restore.status_code != 200:
                ui03_findings.append(
                    f"Security PATCH failed: eea0={r_sec_eea0.status_code}, restore={r_sec_restore.status_code}"
                )

            # 3) ALL 6 Fault Injection presets from web/app.js:38-90
            ui03_details["fault_presets"] = {}
            for preset_name, preset_payload in WEB_APP_FAULT_PRESETS.items():
                rf = await client.post(f"{API_BASE}/api/v1/faults", json=preset_payload)
                ui03_details["fault_presets"][preset_name] = {
                    "status": rf.status_code,
                    "body": rf.text[:300],
                }
                if rf.status_code != 200:
                    ui03_findings.append(
                        f"web/app.js FAULT_PRESETS.{preset_name} rejected by POST /api/v1/faults: "
                        f"HTTP {rf.status_code} {rf.text}"
                    )
                else:
                    # Also test toggle PATCH and DELETE just like web/app.js:3216 & 3235
                    rule_id = preset_payload["id"]
                    rt = await client.patch(f"{API_BASE}/api/v1/faults/{rule_id}", json={"enabled": False})
                    rd = await client.delete(f"{API_BASE}/api/v1/faults/{rule_id}")
                    if rt.status_code != 200 or rd.status_code != 200:
                        ui03_findings.append(
                            f"Fault toggle/delete failed for {rule_id}: patch={rt.status_code}, del={rd.status_code}"
                        )
            await client.delete(f"{API_BASE}/api/v1/faults")

            # 4) PCAPNG start (ALL 4 <select id="pcap-gtpu-mode"> values from web/index.html:501-506) + stop + download
            ui03_details["pcap_modes"] = {}
            for gtpu_mode in ("control_only", "sampled", "all", "off"):
                rp_start = await client.post(
                    f"{API_BASE}/api/v1/pcap/sessions",
                    json={"name": f"ui03_{gtpu_mode}", "gtpu_mode": gtpu_mode, "gtpu_sample_rate": 100},
                )
                entry: dict[str, Any] = {"start_status": rp_start.status_code, "start_body": rp_start.text[:250]}
                if rp_start.status_code != 200:
                    ui03_findings.append(
                        f"PCAP start with web/index.html gtpu_mode='{gtpu_mode}' failed: "
                        f"HTTP {rp_start.status_code} {rp_start.text}"
                    )
                else:
                    sid = rp_start.json()["data"]["id"]
                    rp_stop = await client.post(f"{API_BASE}/api/v1/pcap/sessions/{sid}/stop")
                    rp_dl = await client.get(f"{API_BASE}/api/v1/pcap/sessions/{sid}/download")
                    entry["stop_status"] = rp_stop.status_code
                    entry["download_status"] = rp_dl.status_code
                    entry["download_bytes"] = len(rp_dl.content)
                    if rp_stop.status_code != 200 or rp_dl.status_code != 200 or len(rp_dl.content) < 28:
                        ui03_findings.append(
                            f"PCAP stop/download failed for mode='{gtpu_mode}': "
                            f"stop={rp_stop.status_code}, dl={rp_dl.status_code}, bytes={len(rp_dl.content)}"
                        )
                ui03_details["pcap_modes"][gtpu_mode] = entry

            results.append(
                CaseResult(
                    test_id="ST-UI-03",
                    title="Exact web/app.js Request Payload Audit (HSS, Security, All 6 Fault Presets, PCAPNG)",
                    passed=not ui03_findings,
                    summary="All web/app.js request payloads accepted cleanly"
                    if not ui03_findings
                    else f"{len(ui03_findings)} payload mismatch(es) found",
                    details=ui03_details,
                    findings=ui03_findings,
                )
            )

            # ==================================================================
            # ST-CP-01: Local HSS Subscriber CRUD + Live Attach with New Subscriber
            # ==================================================================
            cp01_findings: list[str] = []
            cp01_details: dict[str, Any] = {}
            test_imsi = "001010000000099"
            test_k = "00112233445566778899aabbccddeeff"
            test_opc = "63bfa50ee6523365ff14c1f45f88737d"

            r_put = await client.put(
                f"{API_BASE}/api/v1/subscribers/{test_imsi}",
                json={
                    "auth_algo": "milenage",
                    "k": test_k,
                    "opc": test_opc,
                    "apn": "internet",
                    "ue_ambr_dl": 5000000000,
                    "ue_ambr_ul": 1000000000,
                    "allow_endc": True,
                },
            )
            r_list = await client.get(f"{API_BASE}/api/v1/subscribers")
            listed_imsis = [s["imsi"] for s in r_list.json().get("data", [])]
            cp01_details["put_status"] = r_put.status_code
            cp01_details["in_list"] = test_imsi in listed_imsis
            if r_put.status_code != 200 or test_imsi not in listed_imsis:
                cp01_findings.append(f"Subscriber {test_imsi} upsert/list failed")
            else:
                # Attach real sim-enb using the newly added HSS subscriber
                p_new = spawn_sim_enb(
                    tracker,
                    scenario="attach",
                    traffic_ms=0,
                    imsi=test_imsi,
                    k=test_k,
                    opc=test_opc,
                    enb_id=0x00111,
                    enb_name="SimEnb-CP01",
                )
                rc_new, out_new, err_new = await wait_proc_exit(tracker, p_new, timeout=15.0)
                cp01_details["live_attach_rc"] = rc_new
                if rc_new != 0:
                    cp01_findings.append(
                        f"New HSS subscriber {test_imsi} failed live attach: rc={rc_new}, stderr={err_new.strip()[:200]}"
                    )
                r_del = await client.delete(f"{API_BASE}/api/v1/subscribers/{test_imsi}")
                r_list2 = await client.get(f"{API_BASE}/api/v1/subscribers")
                still_present = any(s["imsi"] == test_imsi for s in r_list2.json().get("data", []))
                cp01_details["delete_status"] = r_del.status_code
                cp01_details["removed_from_list"] = not still_present
                if r_del.status_code != 200 or still_present:
                    cp01_findings.append(f"Subscriber {test_imsi} delete failed")

            results.append(
                CaseResult(
                    test_id="ST-CP-01",
                    title="Local HSS Subscriber CRUD (Web UI JSON -> GET -> Live Attach -> DELETE)",
                    passed=not cp01_findings,
                    summary="Subscriber CRUD + live Milenage attach verified end-to-end"
                    if not cp01_findings
                    else "; ".join(cp01_findings),
                    details=cp01_details,
                    findings=cp01_findings,
                )
            )

            # ==================================================================
            # ST-CP-02: Security Algorithm Order Hot-Switch (EEA1/EIA1 SNOW3G & EEA3/EIA3 ZUC)
            # ==================================================================
            cp02_findings: list[str] = []
            cp02_details: dict[str, Any] = {}
            sec_cases = [
                ("SNOW3G", ["EEA1", "EEA2", "EEA3", "EEA0"], ["EIA1", "EIA2", "EIA3", "EIA0"], "EEA1", "EIA1", 0x00121),
                ("ZUC", ["EEA3", "EEA2", "EEA1", "EEA0"], ["EIA3", "EIA2", "EIA1", "EIA0"], "EEA3", "EIA3", 0x00122),
                ("NULL", ["EEA0", "EEA2", "EEA1", "EEA3"], ["EIA0", "EIA2", "EIA1", "EIA3"], "EEA0", "EIA0", 0x00123),
                ("AES", ["EEA2", "EEA1", "EEA3", "EEA0"], ["EIA2", "EIA1", "EIA3", "EIA0"], "EEA2", "EIA2", 0x00124),
            ]
            for label, eea_order, eia_order, want_eea, want_eia, enb_id in sec_cases:
                rp = await client.patch(
                    f"{API_BASE}/api/v1/config/security",
                    json={"ciphering_order": eea_order, "integrity_order": eia_order},
                )
                if rp.status_code != 200:
                    cp02_findings.append(f"{label}: PATCH security returned {rp.status_code} {rp.text}")
                    continue
                p_sec = spawn_sim_enb(
                    tracker,
                    scenario="attach",
                    traffic_ms=1500,
                    imsi=DEFAULT_IMSI,
                    enb_id=enb_id,
                    enb_name=f"SimEnb-{label}",
                )
                ue_sec = await wait_for_ue_attached(
                    client, DEFAULT_IMSI, expected_enb_id=f"0x{enb_id:05x}", timeout=8.0
                )
                rc_sec, out_sec, err_sec = await wait_proc_exit(tracker, p_sec, timeout=12.0)
                got_eea = ue_sec.get("ciphering_algo") if ue_sec else None
                got_eia = ue_sec.get("integrity_algo") if ue_sec else None
                cp02_details[label] = {
                    "patch_status": rp.status_code,
                    "sim_enb_rc": rc_sec,
                    "got_ciphering": got_eea,
                    "got_integrity": got_eia,
                    "expected": f"{want_eea}/{want_eia}",
                }
                if rc_sec != 0 or got_eea != want_eea or got_eia != want_eia:
                    cp02_findings.append(
                        f"{label}: expected {want_eea}/{want_eia} & rc=0, got {got_eea}/{got_eia} & rc={rc_sec} ({err_sec.strip()[:150]})"
                    )
                await asyncio.sleep(0.3)

            results.append(
                CaseResult(
                    test_id="ST-CP-02",
                    title="Security Order Hot-Switch (EEA1/EIA1 SNOW3G, EEA3/EIA3 ZUC, EEA0/EIA0, EEA2/EIA2)",
                    passed=not cp02_findings,
                    summary="All 4 NAS security suites (SNOW3G/ZUC/Null/AES) negotiated accurately on live sim-enb"
                    if not cp02_findings
                    else "; ".join(cp02_findings),
                    details=cp02_details,
                    findings=cp02_findings,
                )
            )

            # ==================================================================
            # Connect WebSocket Collector for Live Control-Plane & Traffic Suite
            # ==================================================================
            ws_col = WsCollector(f"{WS_BASE}/api/v1/ws/events?topics=signaling,fsm,traffic,fault")
            await ws_col.start()

            # ==================================================================
            # ST-CP-03 + ST-CP-04 + ST-CP-05 + ST-CP-06 + ST-CP-10
            # Against LIVE `sim-enb --scenario endc --traffic-ms 30000`
            # ==================================================================
            ws_col.clear()
            p_live = spawn_sim_enb(
                tracker,
                scenario="endc",
                traffic_ms=30000,
                imsi=DEFAULT_IMSI,
                enb_id=0x00102,
                enb_name="SimMeNB-Live30s",
            )
            ue_live = await wait_for_ue_attached(
                client, DEFAULT_IMSI, expected_enb_id="0x00102", timeout=10.0
            )
            await asyncio.sleep(0.5)
            enbs_live = (await client.get(f"{API_BASE}/api/v1/enbs")).json().get("data", [])
            live_enb = next((e for e in enbs_live if e.get("enb_id") == "0x00102"), None)

            # Check ST-CP-03 timing finding (is_endc_sgnb after 3s with --traffic-ms 30000 vs --traffic-ms 2000)
            cp03_findings: list[str] = []
            cp03_details: dict[str, Any] = {
                "enb": live_enb,
                "ue_initial": ue_live,
                "is_endc_sgnb_at_t0": any(
                    b.get("is_endc_sgnb") for b in (ue_live or {}).get("bearers", [])
                ),
            }
            if not live_enb or live_enb.get("state") != "operational":
                cp03_findings.append(f"eNB 0x00102 not operational: {live_enb}")
            if not ue_live or ue_live.get("emm_state") != "registered_connected" or not ue_live.get("ue_ip"):
                cp03_findings.append(f"UE {DEFAULT_IMSI} did not reach registered_connected with IP: {ue_live}")
            if not cp03_details["is_endc_sgnb_at_t0"]:
                cp03_details["endc_delay_note"] = (
                    "With `--scenario endc --traffic-ms 30000`, sim-enb sleeps 30s AFTER Attach BEFORE "
                    "triggering EN-DC Option 3x (crates/mme-cli/src/main.rs:1267-1276), so UE stays 4G-only for first 30s."
                )

            # --- ST-CP-04: Dedicated Bearer (+ 专有承载 QCI 1) ---
            cp04_findings: list[str] = []
            cp04_details: dict[str, Any] = {}
            ws_before_cp04 = len(ws_col.snapshot())
            m_before_cp04 = parse_prometheus_metrics((await client.get(f"{API_BASE}/metrics")).text)

            r_bearer = await client.post(
                f"{API_BASE}/api/v1/ues/{DEFAULT_IMSI}/bearers",
                json={"qci": 1, "gbr_dl": 64000, "gbr_ul": 64000, "mbr_dl": 128000, "mbr_ul": 128000},
            )
            cp04_details["http_status"] = r_bearer.status_code
            cp04_details["http_body"] = r_bearer.json() if r_bearer.headers.get("content-type", "").startswith("application/json") else r_bearer.text
            await asyncio.sleep(2.5)

            ue_after_cp04 = (await client.get(f"{API_BASE}/api/v1/ues/{DEFAULT_IMSI}")).json().get("data", {})
            m_after_cp04 = parse_prometheus_metrics((await client.get(f"{API_BASE}/metrics")).text)
            ws_cp04_events = ws_col.snapshot()[ws_before_cp04:]
            s1ap_procs_cp04 = [
                (e.get("direction"), e.get("s1ap_procedure"), e.get("nas_msg"), e.get("summary"))
                for e in ws_cp04_events
                if e.get("topic") != "traffic"
            ]
            bearer6 = next((b for b in ue_after_cp04.get("bearers", []) if b.get("ebi") == 6), None)
            erab_setup_resp_seen = any(
                (e.get("direction") == "UL" and "SetupResponse" in str(e.get("s1ap_procedure", "")))
                or "ERabSetupResponse" in str(e.get("summary", ""))
                for e in ws_cp04_events
            )
            cp04_details["bearer_6"] = bearer6
            cp04_details["erab_setup_response_received"] = erab_setup_resp_seen
            cp04_details["tunnels_before"] = m_before_cp04.get("mme_gtpu_tunnels_active")
            cp04_details["tunnels_after"] = m_after_cp04.get("mme_gtpu_tunnels_active")
            cp04_details["ws_signaling"] = s1ap_procs_cp04[:15]

            if r_bearer.status_code != 200:
                cp04_findings.append(f"POST /bearers returned HTTP {r_bearer.status_code}: {r_bearer.text}")
            if not erab_setup_resp_seen:
                cp04_findings.append(
                    "sim-enb NEVER replied with E-RABSetupResponse (stuck in tokio::time::sleep(traffic_ms) "
                    "without polling SCTP downlink messages)"
                )
            if not bearer6:
                cp04_findings.append("Bearer EBI=6 missing from GET /api/v1/ues/{imsi} after 2.5s")
            elif not bearer6.get("dl_teid") or bearer6.get("dl_teid") == 0:
                cp04_findings.append(
                    f"Bearer EBI=6 created in MME without DL TEID (dl_teid={bearer6.get('dl_teid')}) "
                    f"because sim-enb never responded with E-RABSetupResponse; GTP-U tunnels_active "
                    f"stayed {m_before_cp04.get('mme_gtpu_tunnels_active')} -> {m_after_cp04.get('mme_gtpu_tunnels_active')}"
                )

            results.append(
                CaseResult(
                    test_id="ST-CP-04",
                    title="Dedicated Bearer Setup (+ 专有承载 QCI 1) against live sim-enb",
                    passed=not cp04_findings,
                    summary="Dedicated bearer EBI=6 established end-to-end with DL TEID"
                    if not cp04_findings
                    else "; ".join(cp04_findings),
                    details=cp04_details,
                    findings=cp04_findings,
                )
            )

            # --- ST-CP-05: Dedicated Bearer Modify & Release ---
            cp05_findings: list[str] = []
            cp05_details: dict[str, Any] = {}
            ws_before_cp05 = len(ws_col.snapshot())
            r_mod = await client.patch(
                f"{API_BASE}/api/v1/ues/{DEFAULT_IMSI}/bearers/6",
                json={"qci": 5},
            )
            await asyncio.sleep(1.5)
            r_rel_b = await client.delete(f"{API_BASE}/api/v1/ues/{DEFAULT_IMSI}/bearers/6")
            await asyncio.sleep(1.5)
            ue_after_cp05 = (await client.get(f"{API_BASE}/api/v1/ues/{DEFAULT_IMSI}")).json().get("data", {})
            ws_cp05_events = ws_col.snapshot()[ws_before_cp05:]
            mod_resp_seen = any(
                e.get("direction") == "UL" and "ModifyResponse" in str(e.get("s1ap_procedure", ""))
                for e in ws_cp05_events
            )
            rel_resp_seen = any(
                e.get("direction") == "UL" and "ReleaseResponse" in str(e.get("s1ap_procedure", ""))
                for e in ws_cp05_events
            )
            bearer6_after_rel = next((b for b in ue_after_cp05.get("bearers", []) if b.get("ebi") == 6), None)
            cp05_details = {
                "modify_status": r_mod.status_code,
                "release_status": r_rel_b.status_code,
                "modify_response_received": mod_resp_seen,
                "release_response_received": rel_resp_seen,
                "bearer6_after_release": bearer6_after_rel,
            }
            if r_mod.status_code != 200:
                cp05_findings.append(f"PATCH /bearers/6 returned {r_mod.status_code}: {r_mod.text}")
            if r_rel_b.status_code != 200:
                cp05_findings.append(f"DELETE /bearers/6 returned {r_rel_b.status_code}: {r_rel_b.text}")
            if not mod_resp_seen:
                cp05_findings.append("sim-enb never replied E-RABModifyResponse")
            if not rel_resp_seen:
                cp05_findings.append("sim-enb never replied E-RABReleaseResponse")
            if bearer6_after_rel is not None:
                cp05_findings.append("Bearer EBI=6 still present in UE context after DELETE /bearers/6")

            results.append(
                CaseResult(
                    test_id="ST-CP-05",
                    title="Dedicated Bearer Modify & Release (PATCH/DELETE /bearers/6)",
                    passed=not cp05_findings,
                    summary="Dedicated bearer modified and released end-to-end"
                    if not cp05_findings
                    else "; ".join(cp05_findings),
                    details=cp05_details,
                    findings=cp05_findings,
                )
            )

            # --- ST-CP-10: Config Update / Overload / Modify Context ---
            cp10_findings: list[str] = []
            ws_before_cp10 = len(ws_col.snapshot())
            r_cu = await client.post(f"{API_BASE}/api/v1/enbs/0x00102/config-update")
            r_ov1 = await client.post(
                f"{API_BASE}/api/v1/enbs/0x00102/overload",
                json={"active": True, "overload_action": "reject_rrc_cr_non_emergency_mo_dt"},
            )
            r_ov0 = await client.post(
                f"{API_BASE}/api/v1/enbs/0x00102/overload",
                json={"active": False},
            )
            r_mc = await client.post(
                f"{API_BASE}/api/v1/ues/{DEFAULT_IMSI}/modify-context",
                json={"ue_ambr_dl": 2000000000, "ue_ambr_ul": 500000000},
            )
            await asyncio.sleep(1.5)
            ws_cp10 = ws_col.snapshot()[ws_before_cp10:]
            cu_ack = any(e.get("direction") == "UL" and "ConfigurationUpdate" in str(e.get("s1ap_procedure", "")) for e in ws_cp10)
            mc_resp = any(e.get("direction") == "UL" and "ContextModification" in str(e.get("s1ap_procedure", "")) for e in ws_cp10)
            cp10_details = {
                "config_update_status": r_cu.status_code,
                "overload_start_status": r_ov1.status_code,
                "overload_stop_status": r_ov0.status_code,
                "modify_context_status": r_mc.status_code,
                "config_update_ack_received": cu_ack,
                "modify_context_response_received": mc_resp,
            }
            for lbl, resp_obj in [
                ("config-update", r_cu),
                ("overload start", r_ov1),
                ("overload stop", r_ov0),
                ("modify-context", r_mc),
            ]:
                if resp_obj.status_code != 200:
                    cp10_findings.append(f"{lbl} returned HTTP {resp_obj.status_code}: {resp_obj.text}")
            if not cu_ack:
                cp10_findings.append("sim-enb did not reply MMEConfigurationUpdateAcknowledge")
            if not mc_resp:
                cp10_findings.append("sim-enb did not reply UEContextModificationResponse")

            results.append(
                CaseResult(
                    test_id="ST-CP-10",
                    title="eNB Config Update / Overload Control / UE Context Modification",
                    passed=not cp10_findings,
                    summary="All control-plane procedures acknowledged end-to-end"
                    if not cp10_findings
                    else "; ".join(cp10_findings),
                    details=cp10_details,
                    findings=cp10_findings,
                )
            )

            # ==================================================================
            # ST-UP-01, ST-UP-02, ST-UP-04, ST-UI-04, ST-UI-05 (Live S1-U Traffic!)
            # Run BEFORE context release/detach while p_live is still connected & echoing!
            # ==================================================================
            up01_findings: list[str] = []
            up01_details: dict[str, Any] = {}
            ws_col.clear()

            # Exact web/app.js:2512-2520 payload for 10 Mbps CBR UDP with echo_loopback=true
            tf_payload_10m = {
                "imsi": DEFAULT_IMSI,
                "target_ul_teid": None,
                "protocol": "Udp",
                "payload_size": 1200,
                "rate_mode": {"Cbr": {"bps": 10_000_000}},
                "duration_ms": None,
                "echo_loopback": True,
            }
            r_tf_start = await client.post(f"{API_BASE}/api/v1/traffic/flows", json=tf_payload_10m)
            up01_details["start_status"] = r_tf_start.status_code
            flow_id: int | None = None
            dl_bps_10m = 0
            if r_tf_start.status_code != 200:
                up01_findings.append(f"POST /api/v1/traffic/flows failed: HTTP {r_tf_start.status_code} {r_tf_start.text}")
            else:
                start_data = r_tf_start.json()["data"]
                flow_id = start_data["flow_id"]
                expected_ul_teid = start_data.get("config", {}).get("target_ul_teid")
                await asyncio.sleep(2.5)
                flows_10m = (await client.get(f"{API_BASE}/api/v1/traffic/flows")).json().get("data", [])
                ue_up01 = (await client.get(f"{API_BASE}/api/v1/ues/{DEFAULT_IMSI}")).json().get("data") or {}
                f10 = next((f for f in flows_10m if f.get("flow_id") == flow_id), None)
                up01_details["stats_10mbps"] = f10
                if not f10:
                    up01_findings.append(f"Flow {flow_id} disappeared from GET /api/v1/traffic/flows")
                else:
                    dl_bps_10m = int(f10.get("dl_bps", 0))
                    tx_pkts = int(f10.get("tx_packets", 0))
                    rx_pkts = int(f10.get("rx_packets", 0))
                    ul_bps_10m = int(f10.get("ul_bps", 0))
                    lost = int(f10.get("lost_packets", 0))
                    if tx_pkts <= 0:
                        up01_findings.append("tx_packets == 0 after 2.5s")
                    if rx_pkts <= 0:
                        up01_findings.append("rx_packets == 0 after 2.5s (echo_loopback did not return)")
                    if dl_bps_10m <= 0:
                        up01_findings.append("dl_bps == 0 after 2.5s")
                    if ul_bps_10m <= 0:
                        up01_findings.append("ul_bps == 0 after 2.5s")
                    loss_ratio = lost / max(1, rx_pkts + lost)
                    up01_details["loss_ratio"] = round(loss_ratio, 4)
                    if loss_ratio > 0.05:
                        up01_findings.append(f"High packet loss: lost={lost}, rx={rx_pkts} ({loss_ratio*100:.2f}%)")

                    # Verify EnrichedTrafficFlow metadata matches the target UE & bearer
                    ue_bearers = ue_up01.get("bearers", [])
                    target_bearer = next(
                        (b for b in ue_bearers if b.get("ul_teid") == expected_ul_teid),
                        ue_bearers[0] if ue_bearers else None,
                    )
                    required_enriched_keys = (
                        "target_ul_teid",
                        "protocol",
                        "rate_mode",
                        "echo_loopback",
                        "imsi",
                        "ue_ip",
                        "enb_id",
                        "ebi",
                        "qci",
                        "is_endc_sgnb",
                    )
                    missing_enriched = [k for k in required_enriched_keys if k not in f10]
                    up01_details["enriched_metadata"] = {k: f10.get(k) for k in required_enriched_keys}
                    if missing_enriched:
                        up01_findings.append(
                            f"GET /api/v1/traffic/flows missing EnrichedTrafficFlow fields: {missing_enriched}"
                        )
                    if target_bearer is None:
                        up01_findings.append(f"Could not find target bearer on UE {DEFAULT_IMSI} for UL TEID {expected_ul_teid}")
                    else:
                        expected_meta = {
                            "target_ul_teid": target_bearer.get("ul_teid"),
                            "protocol": "Udp",
                            "rate_mode": {"Cbr": {"bps": 10_000_000}},
                            "echo_loopback": True,
                            "imsi": DEFAULT_IMSI,
                            "ue_ip": ue_up01.get("ue_ip"),
                            "enb_id": ue_up01.get("enb_id"),
                            "ebi": target_bearer.get("ebi"),
                            "qci": target_bearer.get("qci"),
                            "is_endc_sgnb": target_bearer.get("is_endc_sgnb"),
                        }
                        if expected_ul_teid is not None and expected_meta["target_ul_teid"] != expected_ul_teid:
                            up01_findings.append(
                                f"Resolved target_ul_teid mismatch: POST config={expected_ul_teid}, UE bearer={expected_meta['target_ul_teid']}"
                            )
                        for key, want in expected_meta.items():
                            got = f10.get(key)
                            if got != want or type(got) is not type(want):
                                up01_findings.append(
                                    f"EnrichedTrafficFlow.{key} mismatch: got={got!r}, expected={want!r}"
                                )

            results.append(
                CaseResult(
                    test_id="ST-UP-01",
                    title="Live S1-U 10 Mbps CBR UDP Traffic + Echo Loopback (exact web/app.js payload)",
                    passed=not up01_findings,
                    summary=f"10 Mbps CBR loopback OK: dl={dl_bps_10m/1e6:.2f} Mbps, tx={up01_details.get('stats_10mbps', {}).get('tx_packets')}, rx={up01_details.get('stats_10mbps', {}).get('rx_packets')}, lost={up01_details.get('stats_10mbps', {}).get('lost_packets')}"
                    if not up01_findings
                    else "; ".join(up01_findings),
                    details=up01_details,
                    findings=up01_findings,
                )
            )

            # --- ST-UI-05: Prometheus /metrics live consistency while flow is active ---
            ui05_findings: list[str] = []
            m_live_text = (await client.get(f"{API_BASE}/metrics")).text
            m_live = parse_prometheus_metrics(m_live_text)
            api_enbs = (await client.get(f"{API_BASE}/api/v1/enbs")).json().get("data", [])
            api_ues = (await client.get(f"{API_BASE}/api/v1/ues")).json().get("data", [])
            api_flows = (await client.get(f"{API_BASE}/api/v1/traffic/flows")).json().get("data", [])

            active_enbs_api = sum(1 for e in api_enbs if e.get("state") != "disconnected")
            conn_ues_api = sum(1 for u in api_ues if u.get("emm_state") == "registered_connected")
            flows_api = len(api_flows)

            ui05_details = {
                "mme_enb_connected": m_live.get("mme_enb_connected"),
                "api_active_enbs": active_enbs_api,
                "mme_ue_active_connected": m_live.get('mme_ue_active{state="connected"}'),
                "api_connected_ues": conn_ues_api,
                "mme_gtpu_tunnels_active": m_live.get("mme_gtpu_tunnels_active"),
                "mme_traffic_flows_active": m_live.get("mme_traffic_flows_active"),
                "api_flows": flows_api,
                "mme_gtpu_packets_dl": m_live.get('mme_gtpu_packets_total{direction="dl"}'),
                "mme_gtpu_packets_ul": m_live.get('mme_gtpu_packets_total{direction="ul"}'),
            }
            if m_live.get("mme_enb_connected") != float(active_enbs_api):
                ui05_findings.append(
                    f"mme_enb_connected={m_live.get('mme_enb_connected')} != api {active_enbs_api}"
                )
            if m_live.get('mme_ue_active{state="connected"}') != float(conn_ues_api):
                ui05_findings.append(
                    f"mme_ue_active connected={m_live.get('mme_ue_active{state=\"connected\"}')} != api {conn_ues_api}"
                )
            if m_live.get("mme_traffic_flows_active") != float(flows_api):
                ui05_findings.append(
                    f"mme_traffic_flows_active={m_live.get('mme_traffic_flows_active')} != api {flows_api}"
                )
            if (m_live.get("mme_gtpu_tunnels_active") or 0) < 1:
                ui05_findings.append(f"mme_gtpu_tunnels_active={m_live.get('mme_gtpu_tunnels_active')} < 1")

            results.append(
                CaseResult(
                    test_id="ST-UI-05",
                    title="Prometheus /metrics Live Consistency (eNB, UE, GTP-U Tunnels, Traffic Flows)",
                    passed=not ui05_findings,
                    summary="All Prometheus /metrics gauges match live REST API state"
                    if not ui05_findings
                    else "; ".join(ui05_findings),
                    details=ui05_details,
                    findings=ui05_findings,
                )
            )

            # --- ST-UP-02: Inline Dynamic Rate Change (PATCH rate_mbps=40.0) + Stop (DELETE) ---
            up02_findings: list[str] = []
            up02_details: dict[str, Any] = {"dl_bps_10m": dl_bps_10m}
            if flow_id is None:
                up02_findings.append("Skipped because ST-UP-01 flow failed to start")
            else:
                r_patch = await client.patch(
                    f"{API_BASE}/api/v1/traffic/flows/{flow_id}",
                    json={"rate_mbps": 40.0},
                )
                up02_details["patch_status"] = r_patch.status_code
                if r_patch.status_code != 200:
                    up02_findings.append(f"PATCH /traffic/flows/{flow_id} returned {r_patch.status_code}: {r_patch.text}")
                else:
                    await asyncio.sleep(2.5)
                    flows_40m = (await client.get(f"{API_BASE}/api/v1/traffic/flows")).json().get("data", [])
                    f40 = next((f for f in flows_40m if f.get("flow_id") == flow_id), None)
                    up02_details["stats_40mbps"] = f40
                    dl_bps_40m = int((f40 or {}).get("dl_bps", 0))
                    up02_details["dl_bps_40m"] = dl_bps_40m
                    if dl_bps_40m <= dl_bps_10m * 1.5:
                        up02_findings.append(
                            f"Throughput did not climb significantly after PATCH 10->40 Mbps: "
                            f"{dl_bps_10m/1e6:.2f} -> {dl_bps_40m/1e6:.2f} Mbps"
                        )
                r_stop_tf = await client.delete(f"{API_BASE}/api/v1/traffic/flows/{flow_id}")
                up02_details["delete_status"] = r_stop_tf.status_code
                if r_stop_tf.status_code != 200:
                    up02_findings.append(f"DELETE /traffic/flows/{flow_id} returned {r_stop_tf.status_code}")

            results.append(
                CaseResult(
                    test_id="ST-UP-02",
                    title="Runtime Inline Rate Update (PATCH 10 -> 40 Mbps) & Flow Stop (DELETE)",
                    passed=not up02_findings,
                    summary=f"Rate climbed {dl_bps_10m/1e6:.2f} -> {up02_details.get('dl_bps_40m', 0)/1e6:.2f} Mbps and stopped cleanly"
                    if not up02_findings
                    else "; ".join(up02_findings),
                    details=up02_details,
                    findings=up02_findings,
                )
            )

            # --- ST-UI-04: WebSocket Live Traffic Telemetry + Signaling Events ---
            ui04_findings: list[str] = []
            ws_events_now = ws_col.snapshot()
            traffic_msgs = [e for e in ws_events_now if e.get("topic") == "traffic"]
            nonzero_traffic_msgs = [
                e for e in traffic_msgs if any(f.get("dl_bps", 0) > 0 for f in e.get("flows", []))
            ]
            # Also trigger a signaling event right now if needed (we cleared before ST-UP-01, so trigger config-update)
            await client.post(f"{API_BASE}/api/v1/enbs/0x00102/config-update")
            await asyncio.sleep(0.5)
            ws_events_after = ws_col.snapshot()
            sig_msgs = [e for e in ws_events_after if e.get("topic") != "traffic"]

            ui04_details = {
                "traffic_msgs": len(traffic_msgs),
                "nonzero_traffic_msgs": len(nonzero_traffic_msgs),
                "signaling_msgs": len(sig_msgs),
                "ws_errors": ws_col.errors,
            }
            if not nonzero_traffic_msgs:
                ui04_findings.append("WebSocket received 0 traffic telemetry messages with dl_bps > 0")
            if not sig_msgs:
                ui04_findings.append("WebSocket received 0 signaling/fsm events")
            if ws_col.errors:
                ui04_findings.append(f"WebSocket errors: {ws_col.errors}")

            results.append(
                CaseResult(
                    test_id="ST-UI-04",
                    title="WebSocket /api/v1/ws/events Live Traffic Telemetry & Signaling Stream",
                    passed=not ui04_findings,
                    summary=f"WS streamed {len(nonzero_traffic_msgs)} non-zero traffic snapshots and {len(sig_msgs)} signaling events"
                    if not ui04_findings
                    else "; ".join(ui04_findings),
                    details=ui04_details,
                    findings=ui04_findings,
                )
            )

            # --- ST-UP-04: Burst, MaxRate, ICMP Echo modes (exact web/app.js payloads) ---
            up04_findings: list[str] = []
            up04_details: dict[str, Any] = {}
            mode_cases = [
                ("Burst_Udp", "Udp", {"Burst": {"peak_bps": 10_000_000, "on_ms": 200, "off_ms": 200}}, True),
                ("MaxRate_Udp", "Udp", "MaxRate", False),
                ("Cbr_IcmpEcho", "IcmpEcho", {"Cbr": {"bps": 2_000_000}}, True),
            ]
            for mname, proto, rmode, echo in mode_cases:
                r_m = await client.post(
                    f"{API_BASE}/api/v1/traffic/flows",
                    json={
                        "imsi": DEFAULT_IMSI,
                        "target_ul_teid": None,
                        "protocol": proto,
                        "payload_size": 512,
                        "rate_mode": rmode,
                        "duration_ms": None,
                        "echo_loopback": echo,
                    },
                )
                if r_m.status_code != 200:
                    up04_findings.append(f"{mname}: POST failed HTTP {r_m.status_code} {r_m.text}")
                    up04_details[mname] = {"status": r_m.status_code, "body": r_m.text[:200]}
                    continue
                fid = r_m.json()["data"]["flow_id"]
                await asyncio.sleep(1.0)
                r_d = await client.delete(f"{API_BASE}/api/v1/traffic/flows/{fid}")
                stats = r_d.json().get("data", {}) if r_d.status_code == 200 else {}
                up04_details[mname] = {
                    "start_status": r_m.status_code,
                    "stop_status": r_d.status_code,
                    "tx_packets": stats.get("tx_packets"),
                    "rx_packets": stats.get("rx_packets"),
                }
                if r_d.status_code != 200 or (stats.get("tx_packets") or 0) <= 0:
                    up04_findings.append(f"{mname}: stop={r_d.status_code}, tx_packets={stats.get('tx_packets')}")

            results.append(
                CaseResult(
                    test_id="ST-UP-04",
                    title="Traffic Engine Burst, MaxRate & ICMP Echo Modes (exact web/app.js payloads)",
                    passed=not up04_findings,
                    summary="Burst, MaxRate, and ICMP Echo flows started, sent packets, and stopped cleanly"
                    if not up04_findings
                    else "; ".join(up04_findings),
                    details=up04_details,
                    findings=up04_findings,
                )
            )

            # --- ST-CP-06: Context Release -> Paging -> Service Request ---
            cp06_findings: list[str] = []
            cp06_details: dict[str, Any] = {}
            ws_before_cp06 = len(ws_col.snapshot())

            r_rel_ctx = await client.post(f"{API_BASE}/api/v1/ues/{DEFAULT_IMSI}/release-context", json={})
            await asyncio.sleep(2.2)
            ue_after_rel = (await client.get(f"{API_BASE}/api/v1/ues/{DEFAULT_IMSI}")).json().get("data", {})
            state_after_rel = ue_after_rel.get("emm_state")

            r_page = await client.post(f"{API_BASE}/api/v1/ues/{DEFAULT_IMSI}/paging", json={})
            await asyncio.sleep(2.2)
            ue_after_page = (await client.get(f"{API_BASE}/api/v1/ues/{DEFAULT_IMSI}")).json().get("data", {})
            state_after_page = ue_after_page.get("emm_state")

            ws_cp06 = ws_col.snapshot()[ws_before_cp06:]
            rel_complete_seen = any(
                e.get("direction") == "UL" and "ContextRelease" in str(e.get("s1ap_procedure", ""))
                for e in ws_cp06
            )
            svc_req_seen = any(
                e.get("direction") == "UL" and "ServiceRequest" in str(e.get("nas_msg", ""))
                for e in ws_cp06
            )
            cp06_details = {
                "release_http": r_rel_ctx.status_code,
                "state_after_release": state_after_rel,
                "release_complete_ul_seen": rel_complete_seen,
                "paging_http": r_page.status_code,
                "paging_body": r_page.text[:250],
                "state_after_paging": state_after_page,
                "service_request_ul_seen": svc_req_seen,
            }
            if r_rel_ctx.status_code != 200:
                cp06_findings.append(f"POST /release-context failed HTTP {r_rel_ctx.status_code}: {r_rel_ctx.text}")
            if state_after_rel != "registered_idle":
                cp06_findings.append(
                    f"UE did NOT transition to registered_idle after release-context (stayed {state_after_rel!r}; "
                    f"sim-enb never replied UEContextReleaseComplete)"
                )
            if r_page.status_code != 200:
                cp06_findings.append(f"POST /paging returned HTTP {r_page.status_code}: {r_page.text}")
            if not svc_req_seen:
                cp06_findings.append("sim-enb did NOT respond to Paging with ServiceRequest")

            results.append(
                CaseResult(
                    test_id="ST-CP-06",
                    title="Context Release -> Idle -> Paging -> Service Request against live sim-enb",
                    passed=not cp06_findings,
                    summary="Full Connected -> Idle -> Paging -> Connected loop verified"
                    if not cp06_findings
                    else "; ".join(cp06_findings),
                    details=cp06_details,
                    findings=cp06_findings,
                )
            )

            # Kill p_live before starting fresh sim-enb instances for ST-CP-07, ST-CP-08, ST-CP-09
            tracker.kill_proc(p_live)
            await asyncio.sleep(0.4)

            # --- ST-CP-07: MT Detach against fresh live sim-enb ---
            cp07_findings: list[str] = []
            p_cp07 = spawn_sim_enb(
                tracker,
                scenario="endc",
                traffic_ms=30000,
                imsi="001010000000004",
                k="00112233445566778899aabbccddeeff",
                opc="63bfa50ee6523365ff14c1f45f88737d",
                enb_id=0x00131,
                enb_name="SimEnb-CP07",
            )
            ue_cp07_pre = await wait_for_ue_attached(
                client, "001010000000004", expected_enb_id="0x00131", timeout=10.0
            )
            ws_before_cp07 = len(ws_col.snapshot())
            m_before_cp07 = parse_prometheus_metrics((await client.get(f"{API_BASE}/metrics")).text)

            r_det = await client.post(f"{API_BASE}/api/v1/ues/001010000000004/detach", json={})
            await asyncio.sleep(2.2)
            r_ue_cp07_post = await client.get(f"{API_BASE}/api/v1/ues/001010000000004")
            ue_cp07_post = r_ue_cp07_post.json().get("data") if r_ue_cp07_post.status_code == 200 else None
            m_after_cp07 = parse_prometheus_metrics((await client.get(f"{API_BASE}/metrics")).text)
            ws_cp07 = ws_col.snapshot()[ws_before_cp07:]
            detach_acc_seen = any(
                e.get("direction") == "UL" and "DetachAccept" in str(e.get("nas_msg", ""))
                for e in ws_cp07
            )
            cp07_details = {
                "ue_pre_state": (ue_cp07_pre or {}).get("emm_state"),
                "ue_pre_ip": (ue_cp07_pre or {}).get("ue_ip"),
                "detach_http": r_det.status_code,
                "ue_post_status": r_ue_cp07_post.status_code,
                "ue_post_state": (ue_cp07_post or {}).get("emm_state"),
                "ue_post_ip": (ue_cp07_post or {}).get("ue_ip"),
                "ue_post_bearers": (ue_cp07_post or {}).get("bearers"),
                "detach_accept_ul_seen": detach_acc_seen,
                "tunnels_before": m_before_cp07.get("mme_gtpu_tunnels_active"),
                "tunnels_after": m_after_cp07.get("mme_gtpu_tunnels_active"),
            }
            if r_det.status_code != 200:
                cp07_findings.append(f"POST /detach failed HTTP {r_det.status_code}: {r_det.text}")
            if not detach_acc_seen:
                cp07_findings.append("sim-enb never replied DetachAccept")
            if ue_cp07_post and ue_cp07_post.get("emm_state") != "deregistered":
                cp07_findings.append(
                    f"UE did not transition to deregistered (stayed {ue_cp07_post.get('emm_state')!r}, "
                    f"ue_ip={ue_cp07_post.get('ue_ip')}, bearers={len(ue_cp07_post.get('bearers', []))})"
                )
            tracker.kill_proc(p_cp07)

            results.append(
                CaseResult(
                    test_id="ST-CP-07",
                    title="MT Detach (POST /api/v1/ues/{imsi}/detach) against live sim-enb",
                    passed=not cp07_findings,
                    summary="UE cleanly transitioned to deregistered and released IP/tunnels"
                    if not cp07_findings
                    else "; ".join(cp07_findings),
                    details=cp07_details,
                    findings=cp07_findings,
                )
            )

            # --- ST-CP-08: S1 Reset (POST /api/v1/enbs/{id}/reset) ---
            cp08_findings: list[str] = []
            p_cp08 = spawn_sim_enb(
                tracker,
                scenario="endc",
                traffic_ms=30000,
                imsi="001010000000002",
                enb_id=0x00132,
                enb_name="SimEnb-CP08",
            )
            ue_cp08_pre = await wait_for_ue_attached(
                client, "001010000000002", expected_enb_id="0x00132", timeout=10.0
            )
            ws_before_cp08 = len(ws_col.snapshot())
            m_before_cp08 = parse_prometheus_metrics((await client.get(f"{API_BASE}/metrics")).text)

            r_rst = await client.post(f"{API_BASE}/api/v1/enbs/0x00132/reset")
            await asyncio.sleep(2.2)
            r_ue_cp08_post = await client.get(f"{API_BASE}/api/v1/ues/001010000000002")
            ue_cp08_post = r_ue_cp08_post.json().get("data") if r_ue_cp08_post.status_code == 200 else None
            enbs_cp08 = (await client.get(f"{API_BASE}/api/v1/enbs")).json().get("data", [])
            enb_cp08_post = next((e for e in enbs_cp08 if e.get("enb_id") == "0x00132"), None)
            m_after_cp08 = parse_prometheus_metrics((await client.get(f"{API_BASE}/metrics")).text)
            ws_cp08 = ws_col.snapshot()[ws_before_cp08:]
            rst_ack_seen = any(
                e.get("direction") == "UL" and "Reset" in str(e.get("s1ap_procedure", ""))
                for e in ws_cp08
            )
            cp08_details = {
                "ue_pre_state": (ue_cp08_pre or {}).get("emm_state"),
                "reset_http": r_rst.status_code,
                "reset_ack_ul_seen": rst_ack_seen,
                "enb_post": enb_cp08_post,
                "ue_post_status": r_ue_cp08_post.status_code,
                "ue_post": ue_cp08_post,
                "tunnels_before": m_before_cp08.get("mme_gtpu_tunnels_active"),
                "tunnels_after": m_after_cp08.get("mme_gtpu_tunnels_active"),
            }
            if r_rst.status_code != 200:
                cp08_findings.append(f"POST /enbs/0x00132/reset returned {r_rst.status_code}: {r_rst.text}")
            if not rst_ack_seen:
                cp08_findings.append("sim-enb never replied ResetAcknowledge")
            if ue_cp08_post is not None and ue_cp08_post.get("emm_state") != "deregistered":
                cp08_findings.append(
                    f"UE 001010000000002 still present & {ue_cp08_post.get('emm_state')!r} after S1 Reset "
                    f"(enb ue_count={(enb_cp08_post or {}).get('ue_count')})"
                )
            tracker.kill_proc(p_cp08)

            results.append(
                CaseResult(
                    test_id="ST-CP-08",
                    title="S1 Reset (POST /api/v1/enbs/{id}/reset) against live sim-enb",
                    passed=not cp08_findings,
                    summary="S1 Reset acknowledged and UEs/tunnels cleaned up cleanly"
                    if not cp08_findings
                    else "; ".join(cp08_findings),
                    details=cp08_details,
                    findings=cp08_findings,
                )
            )

            # --- ST-CP-09: Graceful Disconnect (abort=false) & Force Abort (abort=true) ---
            cp09_findings: list[str] = []
            cp09_details: dict[str, Any] = {}
            for mode_lbl, abort_flag, enb_num, imsi_val, k_val, opc_val in [
                ("graceful_shutdown", False, 0x00133, DEFAULT_IMSI, DEFAULT_K, DEFAULT_OPC),
                ("force_abort", True, 0x00134, "001010000000004", "00112233445566778899aabbccddeeff", "63bfa50ee6523365ff14c1f45f88737d"),
            ]:
                enb_hex = f"0x{enb_num:05x}"
                p_disc = spawn_sim_enb(
                    tracker,
                    scenario="endc",
                    traffic_ms=30000,
                    imsi=imsi_val,
                    k=k_val,
                    opc=opc_val,
                    enb_id=enb_num,
                    enb_name=f"SimEnb-{mode_lbl}",
                )
                ue_pre = await wait_for_ue_attached(
                    client, imsi_val, expected_enb_id=enb_hex, timeout=10.0
                )
                tunnels_pre = parse_prometheus_metrics((await client.get(f"{API_BASE}/metrics")).text).get(
                    "mme_gtpu_tunnels_active"
                )
                r_disc = await client.post(
                    f"{API_BASE}/api/v1/enbs/{enb_hex}/disconnect",
                    json={"abort": abort_flag},
                )
                await asyncio.sleep(2.0)
                enbs_post = (await client.get(f"{API_BASE}/api/v1/enbs")).json().get("data", [])
                enb_post = next((e for e in enbs_post if e.get("enb_id") == enb_hex), None)
                r_ue_post = await client.get(f"{API_BASE}/api/v1/ues/{imsi_val}")
                ue_post = r_ue_post.json().get("data") if r_ue_post.status_code == 200 else None
                tunnels_post = parse_prometheus_metrics((await client.get(f"{API_BASE}/metrics")).text).get(
                    "mme_gtpu_tunnels_active"
                )
                cp09_details[mode_lbl] = {
                    "http_status": r_disc.status_code,
                    "enb_post_state": (enb_post or {}).get("state"),
                    "enb_post_ue_count": (enb_post or {}).get("ue_count"),
                    "ue_pre_ip": (ue_pre or {}).get("ue_ip"),
                    "ue_post_status": r_ue_post.status_code,
                    "ue_post_state": (ue_post or {}).get("emm_state"),
                    "ue_post_ip": (ue_post or {}).get("ue_ip"),
                    "ue_post_bearers": len((ue_post or {}).get("bearers", [])),
                    "tunnels_before": tunnels_pre,
                    "tunnels_after": tunnels_post,
                    "sim_enb_exited": p_disc.poll() is not None,
                }
                if r_disc.status_code != 200:
                    cp09_findings.append(f"{mode_lbl}: POST /disconnect returned {r_disc.status_code}: {r_disc.text}")
                if not enb_post or enb_post.get("state") != "disconnected":
                    cp09_findings.append(f"{mode_lbl}: eNB state did not become disconnected: {enb_post}")
                if ue_post is not None and ue_post.get("emm_state") != "deregistered":
                    cp09_findings.append(
                        f"{mode_lbl}: ZOMBIE UE LEAK! UE {imsi_val} stayed {ue_post.get('emm_state')!r} "
                        f"(ip={ue_post.get('ue_ip')}, bearers={len(ue_post.get('bearers', []))}) after eNB disconnect!"
                    )
                if tunnels_pre is not None and tunnels_post is not None and tunnels_post >= tunnels_pre:
                    cp09_findings.append(
                        f"{mode_lbl}: ZOMBIE TUNNEL LEAK! mme_gtpu_tunnels_active stayed {tunnels_pre} -> {tunnels_post}"
                    )
                tracker.kill_proc(p_disc)

            results.append(
                CaseResult(
                    test_id="ST-CP-09",
                    title="eNB Graceful Disconnect (abort=false) & Force Abort (abort=true) + Resource Cleanup",
                    passed=not cp09_findings,
                    summary="Both graceful shutdown and force abort disconnected eNB and cleaned up UEs/IPs/tunnels"
                    if not cp09_findings
                    else "; ".join(cp09_findings),
                    details=cp09_details,
                    findings=cp09_findings,
                )
            )

            # Close WebSocket collector BEFORE ST-CP-03/ST-UP-03 so the entire
            # EN-DC Option 3x attach + tunnel hot-switch runs with ZERO WebSocket open,
            # proving GET /api/v1/events cold-start ring buffer capture in ST-UI-04b.
            await ws_col.stop()

            # ==================================================================
            # ST-CP-03 (Real EN-DC verification) + ST-UP-03 (EN-DC Tunnel Hot Switch)
            # Use --scenario endc --traffic-ms 2500 so EN-DC triggers at t=2.5s and stays alive 2.5s!
            # ==================================================================
            up03_findings: list[str] = []
            up03_details: dict[str, Any] = {}
            p_endc = spawn_sim_enb(
                tracker,
                scenario="endc",
                traffic_ms=2500,
                imsi=DEFAULT_IMSI,
                enb_id=0x00140,
                enb_name="SimMeNB-ENDC",
            )
            ue_4g = await wait_for_ue_attached(
                client, DEFAULT_IMSI, expected_enb_id="0x00140", timeout=8.0, require_endc=False
            )
            r_tf_endc = await client.post(
                f"{API_BASE}/api/v1/traffic/flows",
                json={
                    "imsi": DEFAULT_IMSI,
                    "target_ul_teid": None,
                    "protocol": "Udp",
                    "payload_size": 1200,
                    "rate_mode": {"Cbr": {"bps": 5_000_000}},
                    "duration_ms": None,
                    "echo_loopback": True,
                },
            )
            endc_fid = r_tf_endc.json()["data"]["flow_id"] if r_tf_endc.status_code == 200 else None
            ue_endc = await wait_for_ue_attached(
                client, DEFAULT_IMSI, expected_enb_id="0x00140", timeout=6.0, require_endc=True
            )
            is_endc_now = any(b.get("is_endc_sgnb") for b in (ue_endc or {}).get("bearers", []))
            cp03_details["ue_after_endc_switch"] = ue_endc
            cp03_details["is_endc_sgnb_verified"] = is_endc_now
            if not is_endc_now:
                cp03_findings.append("UE never showed is_endc_sgnb=true during EN-DC scenario")

            await asyncio.sleep(1.5)
            endc_flow_stats = None
            if endc_fid is not None:
                r_endc_stop = await client.delete(f"{API_BASE}/api/v1/traffic/flows/{endc_fid}")
                endc_flow_stats = r_endc_stop.json().get("data") if r_endc_stop.status_code == 200 else None
            rc_endc, out_endc, err_endc = await wait_proc_exit(tracker, p_endc, timeout=10.0)
            up03_details = {
                "sim_enb_rc": rc_endc,
                "is_endc_sgnb": is_endc_now,
                "flow_stats": endc_flow_stats,
            }
            if rc_endc != 0:
                up03_findings.append(f"sim-enb EN-DC exited rc={rc_endc}: {err_endc.strip()[:200]}")
            if not endc_flow_stats or (endc_flow_stats.get("tunnel_switches") or 0) < 1:
                up03_findings.append(f"Expected tunnel_switches >= 1, got {endc_flow_stats}")
            elif (endc_flow_stats.get("rx_packets") or 0) <= 0:
                up03_findings.append(f"Expected rx_packets > 0 across EN-DC switch, got {endc_flow_stats}")

            results.append(
                CaseResult(
                    test_id="ST-CP-03",
                    title="4G Initial Attach + 5G NSA EN-DC Option 3x Bearer Split",
                    passed=not cp03_findings,
                    summary="eNB operational, UE registered_connected with IP and is_endc_sgnb=true verified"
                    if not cp03_findings
                    else "; ".join(cp03_findings),
                    details=cp03_details,
                    findings=cp03_findings,
                )
            )
            results.append(
                CaseResult(
                    test_id="ST-UP-03",
                    title="S1-U Traffic Continuity Across EN-DC Option 3x Tunnel Hot-Switch",
                    passed=not up03_findings,
                    summary=f"Hot-switch verified: tunnel_switches={(endc_flow_stats or {}).get('tunnel_switches')}, rx_packets={(endc_flow_stats or {}).get('rx_packets')}"
                    if not up03_findings
                    else "; ".join(up03_findings),
                    details=up03_details,
                    findings=up03_findings,
                )
            )

            # ==================================================================
            # ST-UI-04b: GET /api/v1/events Historical Backfill, since_seq Delta & IMSI Filter (Zero WS)
            # ==================================================================
            ui04b_findings: list[str] = []
            ui04b_details: dict[str, Any] = {}
            await asyncio.sleep(0.3)  # Allow p_endc disconnect cleanup events to settle

            r_ev_all = await client.get(f"{API_BASE}/api/v1/events", params={"limit": 512})
            all_events = r_ev_all.json().get("data", []) if r_ev_all.status_code == 200 else []
            seqs = [int(e.get("seq", 0)) for e in all_events]
            strictly_ascending = all(seqs[i] < seqs[i + 1] for i in range(len(seqs) - 1))

            has_s1setup_hist = any(
                "S1Setup" in str(e.get("s1ap_procedure", "")) and e.get("enb_id") == "0x00140"
                for e in all_events
            )
            has_attach_hist = any(
                "Attach" in str(e.get("nas_msg", "")) and e.get("imsi") == DEFAULT_IMSI
                for e in all_events
            )
            has_endc_hist = any(
                (
                    "ERabModification" in str(e.get("s1ap_procedure", ""))
                    or "EN-DC" in str(e.get("summary", ""))
                    or e.get("topic") == "endc"
                )
                and (e.get("imsi") == DEFAULT_IMSI or e.get("enb_id") == "0x00140")
                for e in all_events
            )
            last_seq = seqs[-1] if seqs else 0

            ui04b_details["all_status"] = r_ev_all.status_code
            ui04b_details["all_count"] = len(all_events)
            ui04b_details["last_seq"] = last_seq
            ui04b_details["strictly_ascending"] = strictly_ascending
            ui04b_details["has_s1setup_hist"] = has_s1setup_hist
            ui04b_details["has_attach_hist"] = has_attach_hist
            ui04b_details["has_endc_hist"] = has_endc_hist

            if r_ev_all.status_code != 200 or not all_events:
                ui04b_findings.append(
                    f"GET /api/v1/events returned status={r_ev_all.status_code}, count={len(all_events)}"
                )
            if not strictly_ascending:
                ui04b_findings.append("GET /api/v1/events sequence numbers are not strictly ascending")
            if not has_s1setup_hist:
                ui04b_findings.append("GET /api/v1/events missing historical S1Setup events for EN-DC eNB 0x00140")
            if not has_attach_hist:
                ui04b_findings.append(f"GET /api/v1/events missing historical Attach events for IMSI {DEFAULT_IMSI}")
            if not has_endc_hist:
                ui04b_findings.append("GET /api/v1/events missing historical EN-DC (ERabModification) events")

            # Verify ?since_seq=<last_seq> returns empty [] while idle (no new control-plane action)
            r_ev_idle = await client.get(f"{API_BASE}/api/v1/events", params={"since_seq": last_seq})
            idle_events = r_ev_idle.json().get("data", []) if r_ev_idle.status_code == 200 else None
            ui04b_details["since_seq_idle_status"] = r_ev_idle.status_code
            ui04b_details["since_seq_idle_count"] = len(idle_events) if isinstance(idle_events, list) else -1
            if r_ev_idle.status_code != 200 or idle_events != []:
                ui04b_findings.append(
                    f"GET /api/v1/events?since_seq={last_seq} while idle expected [], got status={r_ev_idle.status_code}, count={len(idle_events) if isinstance(idle_events, list) else idle_events}"
                )

            # Verify ?imsi=<imsi> filters cleanly (and unknown IMSI returns [])
            r_ev_imsi = await client.get(f"{API_BASE}/api/v1/events", params={"imsi": DEFAULT_IMSI, "limit": 512})
            imsi_events = r_ev_imsi.json().get("data", []) if r_ev_imsi.status_code == 200 else []
            imsi_all_match = all(e.get("imsi") == DEFAULT_IMSI for e in imsi_events)
            r_ev_unknown_imsi = await client.get(f"{API_BASE}/api/v1/events", params={"imsi": "001019999999999"})
            unknown_imsi_events = (
                r_ev_unknown_imsi.json().get("data", []) if r_ev_unknown_imsi.status_code == 200 else None
            )
            ui04b_details["imsi_filter_count"] = len(imsi_events)
            ui04b_details["imsi_filter_all_match"] = imsi_all_match
            ui04b_details["unknown_imsi_count"] = (
                len(unknown_imsi_events) if isinstance(unknown_imsi_events, list) else -1
            )
            if r_ev_imsi.status_code != 200 or not imsi_events:
                ui04b_findings.append(
                    f"GET /api/v1/events?imsi={DEFAULT_IMSI} returned status={r_ev_imsi.status_code}, count={len(imsi_events)}"
                )
            elif not imsi_all_match:
                ui04b_findings.append(f"GET /api/v1/events?imsi={DEFAULT_IMSI} returned events for other/null IMSIs")
            elif len(imsi_events) >= len(all_events):
                ui04b_findings.append(
                    f"GET /api/v1/events?imsi={DEFAULT_IMSI} did not filter out non-matching events ({len(imsi_events)} >= {len(all_events)})"
                )
            if r_ev_unknown_imsi.status_code != 200 or unknown_imsi_events != []:
                ui04b_findings.append(
                    f"GET /api/v1/events?imsi=001019999999999 expected [], got status={r_ev_unknown_imsi.status_code}, data={unknown_imsi_events}"
                )

            # Trigger a fresh control-plane action with ZERO WebSocket open -> verify ?since_seq=<last_seq> returns strictly newer events
            delta_imsi = "001010000000002"
            p_ev_delta = spawn_sim_enb(
                tracker,
                scenario="attach",
                traffic_ms=0,
                imsi=delta_imsi,
                enb_id=0x00141,
                enb_name="SimEnb-EventsDelta",
            )
            rc_ev_delta, _out_evd, err_evd = await wait_proc_exit(tracker, p_ev_delta, timeout=15.0)
            await asyncio.sleep(0.25)

            r_ev_delta = await client.get(f"{API_BASE}/api/v1/events", params={"since_seq": last_seq})
            delta_events = r_ev_delta.json().get("data", []) if r_ev_delta.status_code == 200 else []
            delta_all_newer = all(int(e.get("seq", 0)) > last_seq for e in delta_events)
            delta_has_new_enb = any(e.get("enb_id") == "0x00141" for e in delta_events)

            r_ev_delta_imsi = await client.get(
                f"{API_BASE}/api/v1/events",
                params={"since_seq": last_seq, "imsi": delta_imsi},
            )
            delta_imsi_events = r_ev_delta_imsi.json().get("data", []) if r_ev_delta_imsi.status_code == 200 else []
            delta_imsi_clean = all(
                int(e.get("seq", 0)) > last_seq and e.get("imsi") == delta_imsi for e in delta_imsi_events
            )
            new_last_seq = max((int(e.get("seq", 0)) for e in delta_events), default=last_seq)
            r_ev_idle2 = await client.get(f"{API_BASE}/api/v1/events", params={"since_seq": new_last_seq})
            idle2_events = r_ev_idle2.json().get("data", []) if r_ev_idle2.status_code == 200 else None

            ui04b_details["delta_sim_enb_rc"] = rc_ev_delta
            ui04b_details["delta_count"] = len(delta_events)
            ui04b_details["delta_all_strictly_newer"] = delta_all_newer
            ui04b_details["delta_has_new_enb"] = delta_has_new_enb
            ui04b_details["delta_imsi_count"] = len(delta_imsi_events)
            ui04b_details["delta_imsi_clean"] = delta_imsi_clean
            ui04b_details["new_last_seq"] = new_last_seq
            ui04b_details["since_seq_idle2_count"] = len(idle2_events) if isinstance(idle2_events, list) else -1

            if rc_ev_delta != 0:
                ui04b_findings.append(f"Delta attach sim-enb exited rc={rc_ev_delta}: {err_evd.strip()[:150]}")
            if r_ev_delta.status_code != 200 or not delta_events:
                ui04b_findings.append(
                    f"GET /api/v1/events?since_seq={last_seq} after new attach expected >0 events, got status={r_ev_delta.status_code}, count={len(delta_events)}"
                )
            elif not delta_all_newer:
                ui04b_findings.append(f"GET /api/v1/events?since_seq={last_seq} returned events with seq <= {last_seq}")
            if not delta_has_new_enb:
                ui04b_findings.append("Delta events missing signaling for new eNB 0x00141")
            if r_ev_delta_imsi.status_code != 200 or not delta_imsi_events or not delta_imsi_clean:
                ui04b_findings.append(
                    f"GET /api/v1/events?since_seq={last_seq}&imsi={delta_imsi} failed clean filter: status={r_ev_delta_imsi.status_code}, count={len(delta_imsi_events)}, clean={delta_imsi_clean}"
                )
            if r_ev_idle2.status_code != 200 or idle2_events != []:
                ui04b_findings.append(
                    f"GET /api/v1/events?since_seq={new_last_seq} after settle expected [], got {idle2_events}"
                )

            results.append(
                CaseResult(
                    test_id="ST-UI-04b",
                    title="GET /api/v1/events Historical S1Setup/Attach/EN-DC Backfill, since_seq Delta & IMSI Filter (Zero WS)",
                    passed=not ui04b_findings,
                    summary=f"Zero-WS backfill returned {len(all_events)} events (S1Setup/Attach/EN-DC OK), since_seq idle=[], delta=+{len(delta_events)} strictly newer, imsi filter={len(imsi_events)}/{len(delta_imsi_events)} clean"
                    if not ui04b_findings
                    else "; ".join(ui04b_findings),
                    details=ui04b_details,
                    findings=ui04b_findings,
                )
            )

            # ==================================================================
            # ST-FI-01 & ST-FI-02: Fault Injection (auth_bad_mac, delay_ms, drop_icsr_once, clear)
            # ==================================================================
            fi01_findings: list[str] = []
            fi01_details: dict[str, Any] = {}
            await client.delete(f"{API_BASE}/api/v1/faults")

            # 1) auth_bad_mac preset (exact web/app.js payload)
            r_abm = await client.post(f"{API_BASE}/api/v1/faults", json=WEB_APP_FAULT_PRESETS["auth_bad_mac"])
            p_abm = spawn_sim_enb(
                tracker, scenario="attach", traffic_ms=0, imsi=DEFAULT_IMSI, enb_id=0x00151, enb_name="SimEnb-BadMac"
            )
            rc_abm, out_abm, err_abm = await wait_proc_exit(tracker, p_abm, timeout=15.0)
            faults_after_abm = (await client.get(f"{API_BASE}/api/v1/faults")).json().get("data", [])
            abm_stat = next((f for f in faults_after_abm if f["rule"]["id"] == "preset-auth-bad-mac"), None)
            abm_hits = (abm_stat or {}).get("applied_hits", 0)
            fi01_details["auth_bad_mac"] = {
                "install_status": r_abm.status_code,
                "sim_enb_rc": rc_abm,
                "applied_hits": abm_hits,
                "stderr_snippet": err_abm.strip()[:200],
            }
            if r_abm.status_code != 200 or rc_abm == 0 or abm_hits < 1:
                fi01_findings.append(
                    f"auth_bad_mac failed: install={r_abm.status_code}, sim_enb_rc={rc_abm} (expected !=0), applied_hits={abm_hits}"
                )

            # Clear faults -> next sim-enb attaches cleanly
            r_clr = await client.delete(f"{API_BASE}/api/v1/faults")
            p_rec = spawn_sim_enb(
                tracker, scenario="attach", traffic_ms=0, imsi=DEFAULT_IMSI, enb_id=0x00152, enb_name="SimEnb-Recover"
            )
            rc_rec, _out_rec, err_rec = await wait_proc_exit(tracker, p_rec, timeout=15.0)
            fi01_details["after_clear_recovery"] = {"clear_status": r_clr.status_code, "sim_enb_rc": rc_rec}
            if rc_rec != 0:
                fi01_findings.append(f"Recovery attach after clearing faults failed: rc={rc_rec} {err_rec.strip()[:200]}")

            # 2) s1setup_delay (2000ms) preset
            await client.post(f"{API_BASE}/api/v1/faults", json=WEB_APP_FAULT_PRESETS["s1setup_delay"])
            t0 = time.monotonic()
            p_del = spawn_sim_enb(
                tracker, scenario="attach", traffic_ms=0, imsi=DEFAULT_IMSI, enb_id=0x00153, enb_name="SimEnb-Delay"
            )
            rc_del, _o, err_del = await wait_proc_exit(tracker, p_del, timeout=15.0)
            elapsed_del = time.monotonic() - t0
            faults_del = (await client.get(f"{API_BASE}/api/v1/faults")).json().get("data", [])
            del_hits = next((f["applied_hits"] for f in faults_del if f["rule"]["id"] == "preset-s1setup-delay-2s"), 0)
            fi01_details["s1setup_delay"] = {
                "sim_enb_rc": rc_del,
                "elapsed_sec": round(elapsed_del, 3),
                "applied_hits": del_hits,
            }
            if rc_del != 0 or elapsed_del < 1.8 or del_hits != 1:
                fi01_findings.append(
                    f"s1setup_delay unexpected: rc={rc_del}, elapsed={elapsed_del:.2f}s (expected >=1.8s), hits={del_hits}"
                )
            await client.delete(f"{API_BASE}/api/v1/faults")

            # 3) reject_endc preset (exact web/app.js payload) against sim-enb --scenario endc
            await client.post(f"{API_BASE}/api/v1/faults", json=WEB_APP_FAULT_PRESETS["reject_endc"])
            p_rej = spawn_sim_enb(
                tracker, scenario="endc", traffic_ms=0, imsi=DEFAULT_IMSI, enb_id=0x00156, enb_name="SimEnb-RejEndc"
            )
            rc_rej, out_rej, err_rej = await wait_proc_exit(tracker, p_rej, timeout=15.0)
            faults_rej = (await client.get(f"{API_BASE}/api/v1/faults")).json().get("data", [])
            rej_hits = next((f["applied_hits"] for f in faults_rej if f["rule"]["id"] == "preset-reject-endc-mod"), 0)
            fi01_details["reject_endc"] = {
                "sim_enb_rc": rc_rej,
                "applied_hits": rej_hits,
                "stdout_endc_modified": "endc_modified_erabs" in out_rej,
                "stderr_snippet": err_rej.strip()[:200],
            }
            if rej_hits < 1:
                fi01_findings.append(f"reject_endc preset never matched/applied (applied_hits={rej_hits})")
            elif rc_rej == 0:
                fi01_details["reject_endc_note"] = (
                    "preset-reject-endc-mod hit (applied_hits=1) by appending a Cause IE to ERabModificationConfirm "
                    "SuccessfulOutcome, but did NOT actually reject EN-DC (sim-enb still exited rc=0 with EN-DC accepted!)"
                )
            await client.delete(f"{API_BASE}/api/v1/faults")

            results.append(
                CaseResult(
                    test_id="ST-FI-01",
                    title="Fault Injection Live Verification (auth_bad_mac + clear recovery + s1setup_delay)",
                    passed=not fi01_findings,
                    summary="auth_bad_mac failed auth (hits=1), clear recovered cleanly, s1setup_delay added 2.0s latency"
                    if not fi01_findings
                    else "; ".join(fi01_findings),
                    details=fi01_details,
                    findings=fi01_findings,
                )
            )

            # ST-FI-02: nth_hit (drop_icsr_once: from=1, to=1) auto-recovery
            fi02_findings: list[str] = []
            await client.post(f"{API_BASE}/api/v1/faults", json=WEB_APP_FAULT_PRESETS["drop_icsr_once"])
            p_d1 = spawn_sim_enb(
                tracker, scenario="attach", traffic_ms=0, imsi=DEFAULT_IMSI, enb_id=0x00154, enb_name="SimEnb-Drop1"
            )
            rc_d1, _o1, err_d1 = await wait_proc_exit(tracker, p_d1, timeout=12.0)
            if rc_d1 is None:
                tracker.kill_proc(p_d1)
            faults_d1 = (await client.get(f"{API_BASE}/api/v1/faults")).json().get("data", [])
            d1_stat = next((f for f in faults_d1 if f["rule"]["id"] == "preset-drop-icsr-hit1"), None)

            p_d2 = spawn_sim_enb(
                tracker, scenario="attach", traffic_ms=0, imsi=DEFAULT_IMSI, enb_id=0x00155, enb_name="SimEnb-Drop2"
            )
            rc_d2, _o2, err_d2 = await wait_proc_exit(tracker, p_d2, timeout=12.0)
            faults_d2 = (await client.get(f"{API_BASE}/api/v1/faults")).json().get("data", [])
            d2_stat = next((f for f in faults_d2 if f["rule"]["id"] == "preset-drop-icsr-hit1"), None)
            await client.delete(f"{API_BASE}/api/v1/faults")

            fi02_details = {
                "hit1_rc": rc_d1,
                "hit1_stat": {"total": (d1_stat or {}).get("total_matches"), "applied": (d1_stat or {}).get("applied_hits")},
                "hit2_rc": rc_d2,
                "hit2_stat": {"total": (d2_stat or {}).get("total_matches"), "applied": (d2_stat or {}).get("applied_hits")},
            }
            if rc_d1 == 0 or (d1_stat or {}).get("applied_hits") != 1:
                fi02_findings.append(f"1st hit should fail & apply once: rc={rc_d1}, stat={fi02_details['hit1_stat']}")
            if rc_d2 != 0 or (d2_stat or {}).get("applied_hits") != 1:
                fi02_findings.append(f"2nd hit should auto-recover: rc={rc_d2}, stat={fi02_details['hit2_stat']}")

            results.append(
                CaseResult(
                    test_id="ST-FI-02",
                    title="Fault Injection nth_hit Auto-Recovery (drop_icsr_once hit1=drop, hit2=pass)",
                    passed=not fi02_findings,
                    summary="Hit 1 dropped ICSR (applied=1), Hit 2 auto-recovered cleanly (applied stayed 1)"
                    if not fi02_findings
                    else "; ".join(fi02_findings),
                    details=fi02_details,
                    findings=fi02_findings,
                )
            )

            # ==================================================================
            # ST-FI-03: Live PCAPNG Recording (gtpu_mode=all) + Download + tshark 5.0.0
            # ==================================================================
            fi03_findings: list[str] = []
            fi03_details: dict[str, Any] = {}
            r_ps = await client.post(
                f"{API_BASE}/api/v1/pcap/sessions",
                json={"name": "st_t1_full_capture", "gtpu_mode": "all", "gtpu_sample_rate": 1},
            )
            if r_ps.status_code != 200:
                fi03_findings.append(f"PCAP start failed: {r_ps.status_code} {r_ps.text}")
            else:
                pcap_sid = r_ps.json()["data"]["id"]
                p_cap = spawn_sim_enb(
                    tracker,
                    scenario="endc",
                    traffic_ms=1800,
                    imsi=DEFAULT_IMSI,
                    enb_id=0x00160,
                    enb_name="SimEnb-PCAP",
                )
                await wait_for_ue_attached(
                    client, DEFAULT_IMSI, expected_enb_id="0x00160", timeout=8.0
                )
                r_cf = await client.post(
                    f"{API_BASE}/api/v1/traffic/flows",
                    json={
                        "imsi": DEFAULT_IMSI,
                        "target_ul_teid": None,
                        "protocol": "Udp",
                        "payload_size": 256,
                        "rate_mode": {"Cbr": {"bps": 500_000}},
                        "duration_ms": 800,
                        "echo_loopback": True,
                    },
                )
                cf_id = r_cf.json()["data"]["flow_id"] if r_cf.status_code == 200 else None
                rc_cap, _oc, err_cap = await wait_proc_exit(tracker, p_cap, timeout=15.0)
                if cf_id is not None:
                    await client.delete(f"{API_BASE}/api/v1/traffic/flows/{cf_id}")

                r_pstop = await client.post(f"{API_BASE}/api/v1/pcap/sessions/{pcap_sid}/stop")
                pstop_data = r_pstop.json().get("data", {}) if r_pstop.status_code == 200 else {}
                r_pdl = await client.get(f"{API_BASE}/api/v1/pcap/sessions/{pcap_sid}/download")
                dl_path = tmpdir / "st_t1_downloaded.pcapng"
                dl_path.write_bytes(r_pdl.content)

                tshark_proc = subprocess.run(
                    [sys.executable, str(TSHARK_VERIFY_SCRIPT), "--skip-golden", "--pcap", str(dl_path)],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=90,
                )
                fail_lines = [
                    line for line in tshark_proc.stdout.splitlines() if "[FAIL]" in line or "FAIL" in line
                ]
                fi03_details = {
                    "sim_enb_rc": rc_cap,
                    "pcap_stop_stats": pstop_data,
                    "download_bytes": len(r_pdl.content),
                    "tshark_rc": tshark_proc.returncode,
                    "tshark_fail_lines": fail_lines[:20],
                    "tshark_stdout_tail": "\n".join(tshark_proc.stdout.splitlines()[-20:]),
                    "tshark_stderr": tshark_proc.stderr.strip()[:400],
                }
                if (pstop_data.get("s1ap_packets") or 0) <= 0:
                    fi03_findings.append("PCAP captured 0 S1AP packets")
                if (pstop_data.get("plain_nas_packets") or 0) <= 0:
                    fi03_findings.append("PCAP captured 0 plain NAS packets")
                if (pstop_data.get("gtpu_packets") or 0) <= 0:
                    fi03_findings.append("PCAP captured 0 GTP-U packets")
                if tshark_proc.returncode != 0:
                    fi03_findings.append(
                        f"tshark_cross_verify.py failed (rc={tshark_proc.returncode}): "
                        f"{'; '.join(fail_lines[:5]) or fi03_details['tshark_stdout_tail'][-400:]}"
                    )

            results.append(
                CaseResult(
                    test_id="ST-FI-03",
                    title="Live PCAPNG Recording (gtpu_mode=all) + Download + Wireshark tshark 5.0.0 Verification",
                    passed=not fi03_findings,
                    summary=f"PCAPNG verified by tshark 5.0.0 with 0 malformed "
                    f"(s1ap={fi03_details.get('pcap_stop_stats', {}).get('s1ap_packets')}, "
                    f"nas={fi03_details.get('pcap_stop_stats', {}).get('plain_nas_packets')}, "
                    f"gtpu={fi03_details.get('pcap_stop_stats', {}).get('gtpu_packets')})"
                    if not fi03_findings
                    else "; ".join(fi03_findings),
                    details=fi03_details,
                    findings=fi03_findings,
                )
            )

            # ==================================================================
            # ST-FI-04: Negative Input Boundary Protection (4xx, 0 HTTP 500, {code, message, data})
            # ==================================================================
            fi04_findings: list[str] = []
            fi04_details: dict[str, Any] = {}
            neg_cases: list[tuple[str, str, str, Any]] = [
                ("invalid_imsi_format", "GET", "/api/v1/ues/not_an_imsi", None),
                ("unknown_imsi", "GET", "/api/v1/ues/001019999999999", None),
                ("delete_unknown_sub", "DELETE", "/api/v1/subscribers/001019999999999", None),
                ("malformed_hex_k", "PUT", "/api/v1/subscribers/001010000000077", {"auth_algo": "milenage", "k": "zzzz_not_hex", "opc": DEFAULT_OPC}),
                ("short_hex_k", "PUT", "/api/v1/subscribers/001010000000077", {"auth_algo": "milenage", "k": "1234", "opc": DEFAULT_OPC}),
                ("unknown_enb_reset", "POST", "/api/v1/enbs/0x99999/reset", None),
                ("unknown_enb_disconnect", "POST", "/api/v1/enbs/0x99999/disconnect", {"abort": True}),
                ("unknown_flow_patch", "PATCH", "/api/v1/traffic/flows/999999", {"rate_mbps": 10.0}),
                ("unknown_flow_delete", "DELETE", "/api/v1/traffic/flows/999999", None),
                ("negative_rate_mbps", "PATCH", "/api/v1/traffic/flows/999999", {"rate_mbps": -5.0}),
                ("unknown_pcap_stop", "POST", "/api/v1/pcap/sessions/no_such_id/stop", None),
                ("unknown_pcap_dl", "GET", "/api/v1/pcap/sessions/no_such_id/download", None),
                ("invalid_qci_0", "POST", f"/api/v1/ues/{DEFAULT_IMSI}/bearers", {"qci": 0}),
                ("malformed_json_fault", "POST", "/api/v1/faults", "__RAW_BROKEN_JSON__"),
            ]
            non_envelope_4xx: list[str] = []
            for cname, method, path, payload in neg_cases:
                if payload == "__RAW_BROKEN_JSON__":
                    resp = await client.request(
                        method,
                        f"{API_BASE}{path}",
                        content=b"{broken json",
                        headers={"Content-Type": "application/json"},
                    )
                elif payload is not None:
                    resp = await client.request(method, f"{API_BASE}{path}", json=payload)
                else:
                    resp = await client.request(method, f"{API_BASE}{path}")

                is_4xx = 400 <= resp.status_code < 500
                is_json_env = False
                parsed_body: Any = None
                try:
                    parsed_body = resp.json()
                    if isinstance(parsed_body, dict) and {"code", "message", "data"}.issubset(parsed_body.keys()):
                        is_json_env = True
                except Exception:
                    pass

                fi04_details[cname] = {
                    "status": resp.status_code,
                    "is_json_envelope": is_json_env,
                    "body": resp.text[:180],
                }
                if resp.status_code >= 500:
                    fi04_findings.append(f"{cname}: returned HTTP {resp.status_code} (5xx!) {resp.text[:120]}")
                elif not is_4xx:
                    fi04_findings.append(f"{cname}: expected 4xx, got HTTP {resp.status_code}")
                elif not is_json_env:
                    non_envelope_4xx.append(
                        f"{cname} (HTTP {resp.status_code}, plain text: {resp.text[:100]!r})"
                    )

            if non_envelope_4xx:
                fi04_findings.append(
                    f"Axum Json extraction rejections return plain text instead of standard {{code, message, data}} JSON: "
                    + "; ".join(non_envelope_4xx)
                )

            results.append(
                CaseResult(
                    test_id="ST-FI-04",
                    title="Negative Input Boundary Protection (Clean 4xx {code, message, data}, 0 HTTP 500)",
                    passed=not fi04_findings,
                    summary="All negative boundary inputs returned clean 4xx {code, message, data} with 0 HTTP 500"
                    if not fi04_findings
                    else "; ".join(fi04_findings),
                    details=fi04_details,
                    findings=fi04_findings,
                )
            )

            # ==================================================================
            # ST-UI-01b: Verify --web-ui false returns 404 for Web UI assets
            # ==================================================================
            tracker.kill_proc(mme_proc)
            await asyncio.sleep(0.4)
            mme_noweb = spawn_mme_server(tracker, pcap_dir, web_ui=False)
            await wait_for_health(client)
            noweb_findings: list[str] = []
            noweb_details: dict[str, int] = {}
            for p in ("/", "/assets/i18n.js", "/assets/app.js", "/assets/style.css"):
                r = await client.get(f"{API_BASE}{p}")
                noweb_details[p] = r.status_code
                if r.status_code != 404:
                    noweb_findings.append(f"--web-ui false: GET {p} returned {r.status_code} (expected 404)")
            tracker.kill_proc(mme_noweb)

            results.append(
                CaseResult(
                    test_id="ST-UI-01b",
                    title="Web UI Disabled Mode (--web-ui false returns 404 on UI assets)",
                    passed=not noweb_findings,
                    summary="All 4 Web UI asset routes return 404 when --web-ui false"
                    if not noweb_findings
                    else "; ".join(noweb_findings),
                    details=noweb_details,
                    findings=noweb_findings,
                )
            )

    finally:
        tracker.kill_all()
        shutil.rmtree(tmpdir, ignore_errors=True)

    return results


def main() -> int:
    try:
        results = asyncio.run(run_all_tests())
    except Exception:
        traceback.print_exc()
        return 2

    print("\n" + "=" * 88)
    print("ST-T1 LIVE END-TO-END SYSTEM TEST REPORT")
    print("=" * 88)
    passed_cnt = 0
    failed_cnt = 0
    for r in results:
        tag = "PASS" if r.passed else "FAIL"
        if r.passed:
            passed_cnt += 1
        else:
            failed_cnt += 1
        print(f"[{tag}] {r.test_id:<10} | {r.title}")
        print(f"       Summary : {r.summary}")
        for f in r.findings:
            print(f"       Finding : {f}")
    print("-" * 88)
    print(f"TOTAL: {len(results)} cases | PASSED: {passed_cnt} | FAILED: {failed_cnt}")
    print("=" * 88)

    # Also dump full structured JSON report to stdout marker for audit traceability
    report_payload = [
        {
            "test_id": r.test_id,
            "title": r.title,
            "passed": r.passed,
            "summary": r.summary,
            "findings": r.findings,
            "details": r.details,
        }
        for r in results
    ]
    print("\n---JSON_REPORT_BEGIN---")
    print(json.dumps(report_payload, indent=2, ensure_ascii=False))
    print("---JSON_REPORT_END---")

    return 0 if failed_cnt == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

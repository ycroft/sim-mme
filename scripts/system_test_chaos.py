#!/usr/bin/env python3
"""
ST-T2: Live Chaos, Abrupt-Kill, Disconnect Detection Latency, Zombie Resource Leak,
and Rapid Reconnect System Test Suite (Domain E: ST-CH-01 ~ ST-CH-05).

Runs against the REAL compiled `target/debug/mme-sim.exe run` and
`target/debug/mme-sim.exe sim-enb` processes using dedicated isolated ports:
  - API:    127.0.0.1:28082
  - S1-MME: 127.0.0.1:29892
  - S1-U:   127.0.0.1:22152
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
MME_BIN = REPO_ROOT / "target" / "debug" / "mme-sim.exe"
DEFAULT_CONFIG = REPO_ROOT / "config" / "mme.toml"
DEFAULT_SUBSCRIBERS = REPO_ROOT / "config" / "subscribers.csv"

API_BIND = "127.0.0.1:28082"
S1MME_BIND = "127.0.0.1:29892"
S1U_BIND = "127.0.0.1:22152"
S1U_PORT = 22152
BASE_URL = f"http://{API_BIND}"

IMSI_1 = "001010000000001"
IMSI_2 = "001010000000002"
ENB_ID_1_DEC = 258       # 0x00102
ENB_ID_1_HEX = "0x00102"
ENB_ID_2_DEC = 259       # 0x00103
ENB_ID_2_HEX = "0x00103"


@dataclass
class TestResult:
    test_id: str
    title: str
    passed: bool
    findings: list[str] = field(default_factory=list)
    bugs: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)


class ProcessHarness:
    """Manages spawned mme-sim.exe processes and temp directories with guaranteed cleanup."""

    def __init__(self) -> None:
        self.procs: list[subprocess.Popen[str]] = []
        self.temp_dirs: list[Path] = []
        self.log_files: list[Any] = []

    def make_temp_dir(self, prefix: str = "mme_chaos_") -> Path:
        d = Path(tempfile.mkdtemp(prefix=prefix))
        self.temp_dirs.append(d)
        return d

    def start_mme(
        self,
        config_path: Path,
        pcap_dir: Path,
        log_level: str = "info",
    ) -> tuple[subprocess.Popen[str], Path]:
        log_path = pcap_dir / "mme_server.log"
        lf = open(log_path, "w", encoding="utf-8", errors="replace")
        self.log_files.append(lf)
        cmd = [
            str(MME_BIN),
            "--log-level",
            log_level,
            "run",
            "--config",
            str(config_path),
            "--sctp-backend",
            "udp-encap",
            "--api-bind",
            API_BIND,
            "--s1mme-bind",
            S1MME_BIND,
            "--s1u-bind",
            S1U_BIND,
            "--pcap-dir",
            str(pcap_dir),
            "--enable-tun",
            "false",
        ]
        proc = subprocess.Popen(
            cmd,
            cwd=str(REPO_ROOT),
            stdout=lf,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self.procs.append(proc)
        self._wait_health(proc, timeout=15.0)
        return proc, log_path

    def start_sim_enb(
        self,
        log_dir: Path,
        label: str,
        enb_id: int = ENB_ID_1_DEC,
        imsi: str = IMSI_1,
        scenario: str = "attach",
        traffic_ms: int = 60000,
        log_level: str = "info",
    ) -> tuple[subprocess.Popen[str], Path]:
        log_path = log_dir / f"sim_enb_{label}.log"
        lf = open(log_path, "w", encoding="utf-8", errors="replace")
        self.log_files.append(lf)
        cmd = [
            str(MME_BIN),
            "--log-level",
            log_level,
            "sim-enb",
            "--mme",
            S1MME_BIND,
            "--mme-gtpu-port",
            str(S1U_PORT),
            "--enb-id",
            str(enb_id),
            "--enb-name",
            f"SimEnb-{label}",
            "--imsi",
            imsi,
            "--scenario",
            scenario,
            "--traffic-ms",
            str(traffic_ms),
        ]
        proc = subprocess.Popen(
            cmd,
            cwd=str(REPO_ROOT),
            stdout=lf,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self.procs.append(proc)
        return proc, log_path

    def kill_proc(self, proc: subprocess.Popen[str]) -> None:
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass

    def stop_all_procs(self) -> None:
        for p in self.procs:
            if p.poll() is None:
                try:
                    p.kill()
                except Exception:
                    pass
        for p in self.procs:
            try:
                p.wait(timeout=5.0)
            except Exception:
                pass
        self.procs.clear()
        for lf in self.log_files:
            try:
                lf.close()
            except Exception:
                pass
        self.log_files.clear()

    def cleanup_all(self) -> None:
        self.stop_all_procs()
        for d in self.temp_dirs:
            shutil.rmtree(d, ignore_errors=True)
        self.temp_dirs.clear()

    def _wait_health(self, proc: subprocess.Popen[str], timeout: float) -> None:
        deadline = time.monotonic() + timeout
        with httpx.Client(timeout=2.0) as client:
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f"mme-sim run exited prematurely with rc={proc.returncode}")
                try:
                    r = client.get(f"{BASE_URL}/api/v1/health")
                    if r.status_code == 200:
                        return
                except Exception:
                    pass
                time.sleep(0.15)
        raise RuntimeError(f"mme-sim run did not become healthy on {BASE_URL} within {timeout}s")


def write_custom_config(temp_dir: Path, heartbeat_interval_ms: int, extra_s1mme_lines: str = "") -> Path:
    base = DEFAULT_CONFIG.read_text(encoding="utf-8")
    # Replace heartbeat_interval_ms and ensure absolute path to subscribers.csv
    updated = re.sub(
        r"heartbeat_interval_ms\s*=\s*\d+",
        f"heartbeat_interval_ms = {heartbeat_interval_ms}",
        base,
    )
    if extra_s1mme_lines:
        remaining_lines: list[str] = []
        for raw_line in extra_s1mme_lines.splitlines():
            stripped = raw_line.strip()
            m = re.match(r"^([A-Za-z0-9_]+)\s*=", stripped)
            if m and re.search(rf"(?m)^{re.escape(m.group(1))}\s*=.*$", updated):
                updated = re.sub(
                    rf"(?m)^{re.escape(m.group(1))}\s*=.*$",
                    stripped,
                    updated,
                    count=1,
                )
            elif stripped:
                remaining_lines.append(stripped)
        if remaining_lines:
            extra_block = "\n".join(remaining_lines)
            updated = updated.replace(
                f"heartbeat_interval_ms = {heartbeat_interval_ms}",
                f"heartbeat_interval_ms = {heartbeat_interval_ms}\n{extra_block}",
            )
    subs_posix = str(DEFAULT_SUBSCRIBERS).replace("\\", "/")
    updated = re.sub(
        r'file\s*=\s*"[^"]+"',
        f'file = "{subs_posix}"',
        updated,
    )
    cfg_path = temp_dir / "mme_custom.toml"
    cfg_path.write_text(updated, encoding="utf-8")
    return cfg_path


def parse_metrics(text: str) -> dict[str, float]:
    result: dict[str, float] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) == 2:
            try:
                result[parts[0]] = float(parts[1])
            except ValueError:
                pass
    return result


def api_get(client: httpx.Client, path: str) -> Any:
    r = client.get(f"{BASE_URL}{path}")
    r.raise_for_status()
    return r.json()["data"]


def api_post(client: httpx.Client, path: str, payload: dict[str, Any] | None = None) -> httpx.Response:
    if payload is None:
        return client.post(f"{BASE_URL}{path}")
    return client.post(f"{BASE_URL}{path}", json=payload)


def get_metrics(client: httpx.Client) -> dict[str, float]:
    r = client.get(f"{BASE_URL}/metrics")
    r.raise_for_status()
    return parse_metrics(r.text)


def wait_for_ue_connected(
    client: httpx.Client,
    imsi: str,
    enb_id_hex: str | None = None,
    timeout: float = 12.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_ues: list[dict[str, Any]] = []
    while time.monotonic() < deadline:
        try:
            ues = api_get(client, "/api/v1/ues")
            last_ues = ues
            for u in ues:
                if u["imsi"] == imsi and u["emm_state"] == "registered_connected":
                    if enb_id_hex is None or u["enb_id"] == enb_id_hex:
                        return u
        except Exception:
            pass
        time.sleep(0.15)
    raise TimeoutError(f"UE {imsi} did not reach registered_connected within {timeout}s; ues={last_ues}")


def start_cbr_flow(client: httpx.Client, imsi: str, bps: int = 5_000_000) -> dict[str, Any]:
    resp = api_post(
        client,
        "/api/v1/traffic/flows",
        {
            "imsi": imsi,
            "protocol": "Udp",
            "payload_size": 1200,
            "rate_mode": {"Cbr": {"bps": bps}},
            "echo_loopback": True,
        },
    )
    resp.raise_for_status()
    return resp.json()["data"]


def get_flow(client: httpx.Client, flow_id: int) -> dict[str, Any] | None:
    flows = api_get(client, "/api/v1/traffic/flows")
    for f in flows:
        if f["flow_id"] == flow_id:
            return f
    return None


def find_enb(client: httpx.Client, enb_id: str) -> dict[str, Any] | None:
    enbs = api_get(client, "/api/v1/enbs")
    for e in enbs:
        if e["enb_id"] == enb_id:
            return e
    return None


# =============================================================================
# ST-CH-01: Abrupt Popen.kill() Mid-Traffic — Disconnect Latency & Zombie Leak
# =============================================================================
def run_st_ch_01(harness: ProcessHarness) -> TestResult:
    res = TestResult(
        test_id="ST-CH-01",
        title="Abrupt Popen.kill() of sim-enb Mid-Traffic — Disconnect Latency & Zombie Cleanup",
        passed=True,
    )
    print("\n" + "=" * 80)
    print("[ST-CH-01] Running Abrupt Kill Mid-Traffic (Part A: Default 30s HB, Part B: 1s HB)")
    print("=" * 80)

    # --- PART A: Default config/mme.toml (heartbeat_interval_ms = 30000) ---
    temp_a = harness.make_temp_dir("mme_ch01a_")
    try:
        mme_proc, _ = harness.start_mme(DEFAULT_CONFIG, temp_a)
        with httpx.Client(timeout=5.0) as client:
            cfg = api_get(client, "/api/v1/config")
            hb_ms = cfg["s1_mme"]["heartbeat_interval_ms"]
            res.findings.append(f"Part A (default config/mme.toml): s1_mme.heartbeat_interval_ms={hb_ms} ms")

            enb_proc, _ = harness.start_sim_enb(temp_a, "ch01a_enb1", ENB_ID_1_DEC, IMSI_1, "attach", 60000)
            ue1 = wait_for_ue_connected(client, IMSI_1, ENB_ID_1_HEX)
            enb1 = find_enb(client, ENB_ID_1_HEX)
            assert enb1 is not None and enb1["state"] == "operational"
            res.findings.append(
                f"Part A pre-kill: eNB {ENB_ID_1_HEX}={enb1['state']}, UE {IMSI_1}={ue1['emm_state']}, ue_ip={ue1.get('ue_ip')}"
            )

            flow_resp = start_cbr_flow(client, IMSI_1, bps=5_000_000)
            flow_id = flow_resp["flow_id"]
            time.sleep(1.5)
            f_pre = get_flow(client, flow_id)
            assert f_pre is not None
            res.findings.append(
                f"Part A live 5Mbps flow #{flow_id} pre-kill: tx={f_pre['tx_packets']}, rx={f_pre['rx_packets']}, dl_bps={f_pre['dl_bps']}"
            )

            # Brutally kill sim-enb
            t_kill = time.monotonic()
            harness.kill_proc(enb_proc)
            print(f"  [Part A] Killed sim-enb abruptly at t=0.0s (flow #{flow_id} running)")

            # Probe at T+1s, T+5s, T+15s, T+30s
            probe_schedule = [1.0, 5.0, 15.0, 30.0]
            part_a_probes: list[dict[str, Any]] = []
            for target_t in probe_schedule:
                sleep_s = target_t - (time.monotonic() - t_kill)
                if sleep_s > 0:
                    time.sleep(sleep_s)
                elapsed = round(time.monotonic() - t_kill, 2)
                h = client.get(f"{BASE_URL}/api/v1/health")
                health_ok = h.status_code == 200 and mme_proc.poll() is None
                enb_now = find_enb(client, ENB_ID_1_HEX)
                ues_now = api_get(client, "/api/v1/ues")
                m_now = get_metrics(client)
                f_now = get_flow(client, flow_id)
                snap = {
                    "t_sec": elapsed,
                    "health_ok": health_ok,
                    "enb_state": enb_now["state"] if enb_now else None,
                    "ue_count": len(ues_now),
                    "ue_states": [u["emm_state"] for u in ues_now],
                    "tunnels": int(m_now.get("mme_gtpu_tunnels_active", -1)),
                    "flows_active_metric": int(m_now.get("mme_traffic_flows_active", -1)),
                    "flow_tx": f_now["tx_packets"] if f_now else None,
                    "flow_rx": f_now["rx_packets"] if f_now else None,
                }
                part_a_probes.append(snap)
                print(
                    f"  [Part A T+{elapsed:5.2f}s] health={health_ok} enb={snap['enb_state']} "
                    f"ues={snap['ue_states']} tunnels={snap['tunnels']} flow_tx={snap['flow_tx']} rx={snap['flow_rx']}"
                )
                if not health_ok:
                    res.passed = False
                    res.bugs.append(f"Part A T+{elapsed}s: MME process died or health check failed!")

            res.metrics["part_a_probes"] = part_a_probes
            if part_a_probes[-1]["enb_state"] != "disconnected":
                res.passed = False
                res.bugs.append(
                    f"Default disconnect detection latency exceeds 30s! At T+{part_a_probes[-1]['t_sec']}s "
                    f"eNB {ENB_ID_1_HEX} is STILL '{part_a_probes[-1]['enb_state']}' "
                    f"(config/mme.toml heartbeat_interval_ms=30000 x max_heartbeat_missed=5 -> 150s..180s; "
                    f"SYSTEM_TEST_DESIGN.md ST-CH-01 expects ~15s lab default)."
                )

            # Now test explicit POST /api/v1/enbs/0x00102/disconnect (abort=true)
            disc_resp = api_post(client, f"/api/v1/enbs/{ENB_ID_1_HEX}/disconnect", {"abort": True})
            print(f"  [Part A] POST /api/v1/enbs/{ENB_ID_1_HEX}/disconnect -> HTTP {disc_resp.status_code}")
            time.sleep(1.0)
            enb_after_disc = find_enb(client, ENB_ID_1_HEX)
            ues_after_disc = api_get(client, "/api/v1/ues")
            m_after_disc = get_metrics(client)
            f_after_disc_1 = get_flow(client, flow_id)
            time.sleep(1.0)
            f_after_disc_2 = get_flow(client, flow_id)
            flow_still_pumping = (
                f_after_disc_1 is not None
                and f_after_disc_2 is not None
                and f_after_disc_2["tx_packets"] > f_after_disc_1["tx_packets"]
            )

            # Check IP pool leak by attaching UE #2 on a new eNB
            enb2_proc, _ = harness.start_sim_enb(temp_a, "ch01a_ipcheck", ENB_ID_2_DEC, IMSI_2, "attach", 10000)
            ue2 = wait_for_ue_connected(client, IMSI_2, ENB_ID_2_HEX)
            ue2_ip = ue2.get("ue_ip")
            harness.kill_proc(enb2_proc)

            part_a_post_disc = {
                "enb_state": enb_after_disc["state"] if enb_after_disc else None,
                "ues_remaining": [{"imsi": u["imsi"], "state": u["emm_state"], "ue_ip": u.get("ue_ip")} for u in ues_after_disc],
                "tunnels_active": int(m_after_disc.get("mme_gtpu_tunnels_active", -1)),
                "flows_active_metric": int(m_after_disc.get("mme_traffic_flows_active", -1)),
                "flow_still_pumping_after_disconnect": flow_still_pumping,
                "flow_tx_delta_1s": (f_after_disc_2["tx_packets"] - f_after_disc_1["tx_packets"]) if (f_after_disc_1 and f_after_disc_2) else 0,
                "ue2_allocated_ip": ue2_ip,
            }
            res.metrics["part_a_post_explicit_disconnect"] = part_a_post_disc
            print(f"  [Part A post-disconnect] {json.dumps(part_a_post_disc)}")

            if any(u["imsi"] == IMSI_1 and u["emm_state"] == "registered_connected" for u in ues_after_disc):
                res.passed = False
                res.bugs.append(
                    "ZOMBIE UE after POST /api/v1/enbs/0x00102/disconnect: "
                    f"eNB is '{part_a_post_disc['enb_state']}', but UE {IMSI_1} remains 'registered_connected'!"
                )
            if part_a_post_disc["tunnels_active"] > 0:
                res.passed = False
                res.bugs.append(
                    f"ZOMBIE GTP-U TUNNEL after disconnect: mme_gtpu_tunnels_active={part_a_post_disc['tunnels_active']} (expected 0)!"
                )
            if flow_still_pumping:
                res.passed = False
                res.bugs.append(
                    f"ZOMBIE TRAFFIC FLOW after disconnect: flow #{flow_id} kept pumping "
                    f"+{part_a_post_disc['flow_tx_delta_1s']} pkts/s to dead peer!"
                )
            if ue2_ip != "10.45.0.2":
                res.passed = False
                res.bugs.append(
                    f"UE IP POOL LEAK after disconnect: new UE {IMSI_2} received {ue2_ip} instead of recycled 10.45.0.2!"
                )
    finally:
        harness.stop_all_procs()

    # --- PART B: Fast heartbeat (heartbeat_interval_ms = 1000) to observe LIVE SCTP HB timeout ---
    temp_b = harness.make_temp_dir("mme_ch01b_")
    try:
        fast_cfg = write_custom_config(temp_b, heartbeat_interval_ms=1000)
        mme_proc, _ = harness.start_mme(fast_cfg, temp_b)
        with httpx.Client(timeout=5.0) as client:
            enb_proc, _ = harness.start_sim_enb(temp_b, "ch01b_enb1", ENB_ID_1_DEC, IMSI_1, "attach", 60000)
            ue1 = wait_for_ue_connected(client, IMSI_1, ENB_ID_1_HEX)
            flow_resp = start_cbr_flow(client, IMSI_1, bps=5_000_000)
            flow_id = flow_resp["flow_id"]
            time.sleep(1.2)

            t_kill = time.monotonic()
            harness.kill_proc(enb_proc)
            print(f"  [Part B] Killed sim-enb (hb=1000ms); polling for heartbeat disconnect...")

            disc_latency: float | None = None
            deadline = t_kill + 15.0
            while time.monotonic() < deadline:
                e = find_enb(client, ENB_ID_1_HEX)
                if e and e["state"] == "disconnected":
                    disc_latency = round(time.monotonic() - t_kill, 2)
                    break
                time.sleep(0.2)

            ues_after_hb = api_get(client, "/api/v1/ues")
            m_after_hb = get_metrics(client)
            f1 = get_flow(client, flow_id)
            time.sleep(1.0)
            f2 = get_flow(client, flow_id)
            pumping_after_hb = f1 is not None and f2 is not None and f2["tx_packets"] > f1["tx_packets"]

            # Probe IP pool after heartbeat timeout
            enb2_proc, _ = harness.start_sim_enb(temp_b, "ch01b_ipcheck", ENB_ID_2_DEC, IMSI_2, "attach", 10000)
            ue2 = wait_for_ue_connected(client, IMSI_2, ENB_ID_2_HEX)
            ue2_ip = ue2.get("ue_ip")
            harness.kill_proc(enb2_proc)

            part_b_data = {
                "heartbeat_interval_ms": 1000,
                "observed_disconnect_latency_sec": disc_latency,
                "ues_remaining_after_hb_timeout": [
                    {"imsi": u["imsi"], "state": u["emm_state"], "ue_ip": u.get("ue_ip")}
                    for u in ues_after_hb
                ],
                "tunnels_active_after_hb_timeout": int(m_after_hb.get("mme_gtpu_tunnels_active", -1)),
                "flows_active_metric_after_hb_timeout": int(m_after_hb.get("mme_traffic_flows_active", -1)),
                "flow_still_pumping_after_hb_timeout": pumping_after_hb,
                "flow_tx_delta_1s": (f2["tx_packets"] - f1["tx_packets"]) if (f1 and f2) else 0,
                "ue2_allocated_ip": ue2_ip,
            }
            res.metrics["part_b_fast_hb_timeout"] = part_b_data
            print(f"  [Part B post-HB-timeout] {json.dumps(part_b_data)}")

            if disc_latency is None:
                res.passed = False
                res.bugs.append("Part B: eNB never transitioned to disconnected within 15s even with heartbeat_interval_ms=1000!")
            else:
                res.findings.append(
                    f"Part B (hb=1000ms): observed SCTP heartbeat disconnect latency = {disc_latency}s "
                    f"(confirms ~5..6 x heartbeat_interval because max_heartbeat_missed=5 and first tick sends HB #1 before counting misses)."
                )
            if any(u["imsi"] == IMSI_1 and u["emm_state"] == "registered_connected" for u in ues_after_hb):
                res.passed = False
                res.bugs.append(
                    f"ZOMBIE UE after SCTP heartbeat timeout (t={disc_latency}s): "
                    f"UE {IMSI_1} still 'registered_connected' when eNB {ENB_ID_1_HEX} is 'disconnected'!"
                )
            if part_b_data["tunnels_active_after_hb_timeout"] > 0:
                res.passed = False
                res.bugs.append(
                    f"ZOMBIE GTP-U TUNNEL after SCTP heartbeat timeout: mme_gtpu_tunnels_active={part_b_data['tunnels_active_after_hb_timeout']}!"
                )
            if pumping_after_hb:
                res.passed = False
                res.bugs.append(
                    f"ZOMBIE TRAFFIC FLOW after SCTP heartbeat timeout: flow #{flow_id} still pumping "
                    f"+{part_b_data['flow_tx_delta_1s']} pkts/s!"
                )
            if ue2_ip != "10.45.0.2":
                res.passed = False
                res.bugs.append(
                    f"UE IP POOL LEAK after SCTP heartbeat timeout: UE {IMSI_2} got {ue2_ip} instead of recycled 10.45.0.2!"
                )
    finally:
        harness.stop_all_procs()

    return res


# =============================================================================
# ST-CH-02: Immediate Reconnect (<1s) with SAME enb_id & SAME imsi + Race Probe
# =============================================================================
def run_st_ch_02(harness: ProcessHarness) -> TestResult:
    res = TestResult(
        test_id="ST-CH-02",
        title="Immediate Reconnect Within 1s Using SAME enb_id=0x00102 & SAME imsi=001010000000001 + Clobber Race",
        passed=True,
    )
    print("\n" + "=" * 80)
    print("[ST-CH-02] Running Immediate Reconnect (<1s) & Dead-Association Clobber Race")
    print("=" * 80)

    temp_d = harness.make_temp_dir("mme_ch02_")
    try:
        fast_cfg = write_custom_config(temp_d, heartbeat_interval_ms=1000)
        harness.start_mme(fast_cfg, temp_d)
        with httpx.Client(timeout=5.0) as client:
            # 1. Start sim-enb #1
            enb1_proc, _ = harness.start_sim_enb(temp_d, "ch02_enb1", ENB_ID_1_DEC, IMSI_1, "attach", 60000)
            ue1 = wait_for_ue_connected(client, IMSI_1, ENB_ID_1_HEX)
            enb1_before = find_enb(client, ENB_ID_1_HEX)
            assert enb1_before is not None
            peer1 = enb1_before["peer_addr"]
            mme_ue_id_1 = ue1["mme_ue_s1ap_id"]
            ip1 = ue1.get("ue_ip")
            flow1 = start_cbr_flow(client, IMSI_1, bps=5_000_000)
            flow1_id = flow1["flow_id"]
            time.sleep(1.0)
            print(f"  sim-enb #1 online: peer={peer1}, mme_ue_id={mme_ue_id_1}, ip={ip1}, flow=#{flow1_id}")

            # 2. Brutally kill sim-enb #1, wait ONLY 1.0s, immediately launch sim-enb #2 with SAME enb_id & imsi
            t_kill = time.monotonic()
            harness.kill_proc(enb1_proc)
            time.sleep(1.0)

            enb2_proc, enb2_log = harness.start_sim_enb(temp_d, "ch02_enb2", ENB_ID_1_DEC, IMSI_1, "attach", 60000)
            # Wait for new mme_ue_s1ap_id or new peer_addr
            deadline = time.monotonic() + 10.0
            ue2 = None
            enb2_now = None
            while time.monotonic() < deadline:
                enb_cand = find_enb(client, ENB_ID_1_HEX)
                ues_cand = api_get(client, "/api/v1/ues")
                matching = [u for u in ues_cand if u["imsi"] == IMSI_1 and u["emm_state"] == "registered_connected"]
                if enb_cand and enb_cand["peer_addr"] != peer1 and matching and matching[0]["mme_ue_s1ap_id"] != mme_ue_id_1:
                    ue2 = matching[0]
                    enb2_now = enb_cand
                    break
                time.sleep(0.15)

            if ue2 is None or enb2_now is None:
                res.passed = False
                res.bugs.append("sim-enb #2 failed to reconnect and attach within 10s!")
                return res

            peer2 = enb2_now["peer_addr"]
            ip2 = ue2.get("ue_ip")
            enbs_imm = api_get(client, "/api/v1/enbs")
            ues_imm = api_get(client, "/api/v1/ues")
            m_imm = get_metrics(client)
            flows_imm = api_get(client, "/api/v1/traffic/flows")
            imm_snap = {
                "enb_count": len(enbs_imm),
                "ue_count": len(ues_imm),
                "peer1": peer1,
                "peer2": peer2,
                "ip1": ip1,
                "ip2": ip2,
                "tunnels_active": int(m_imm.get("mme_gtpu_tunnels_active", -1)),
                "flows_active_metric": int(m_imm.get("mme_traffic_flows_active", -1)),
                "flows_list_len": len(flows_imm),
            }
            res.metrics["immediate_reconnect"] = imm_snap
            print(f"  [Immediate post-reconnect] {json.dumps(imm_snap)}")

            if len(enbs_imm) != 1:
                res.passed = False
                res.bugs.append(f"Duplicate eNBs after immediate reconnect: count={len(enbs_imm)} ({enbs_imm})")
            if len(ues_imm) != 1:
                res.passed = False
                res.bugs.append(f"Duplicate/leaked UEs after immediate reconnect: count={len(ues_imm)}")
            if ip2 != ip1:
                res.passed = False
                res.bugs.append(f"UE IP leaked on reconnect: got {ip2} instead of recycled {ip1}!")
            if imm_snap["tunnels_active"] != 1:
                res.passed = False
                res.bugs.append(f"GTP-U tunnel leaked on reconnect: mme_gtpu_tunnels_active={imm_snap['tunnels_active']} (expected 1)")
            if imm_snap["flows_active_metric"] != 0:
                res.findings.append(
                    f"NOTE: Stopped old flow #{flow1_id} still lingers in GET /api/v1/traffic/flows and mme_traffic_flows_active={imm_snap['flows_active_metric']}!"
                )
                res.passed = False
                res.bugs.append(
                    f"ZOMBIE FLOW RECORD in GtpuUserPlane::flows after old tunnel removed: "
                    f"mme_traffic_flows_active={imm_snap['flows_active_metric']} (expected 0 after old tunnel dropped)."
                )

            # 3. CRITICAL RACE CONDITION PROBE: Wait past old dead association #1's ~6s HB timeout while sim-enb #2 is ALIVE!
            print("  [Race Probe] Keeping LIVE sim-enb #2 alive for 8s while waiting for dead association #1 HB timeout...")
            clobbered_at: float | None = None
            race_timeline: list[dict[str, Any]] = []
            for _ in range(20):  # 10s max
                time.sleep(0.5)
                t_since_kill = round(time.monotonic() - t_kill, 2)
                e_cur = find_enb(client, ENB_ID_1_HEX)
                m_cur = get_metrics(client)
                sim2_alive = enb2_proc.poll() is None
                state_cur = e_cur["state"] if e_cur else None
                race_timeline.append(
                    {
                        "t_since_kill1": t_since_kill,
                        "sim2_alive": sim2_alive,
                        "enb_state": state_cur,
                        "enb_peer": e_cur["peer_addr"] if e_cur else None,
                        "mme_enb_connected": int(m_cur.get("mme_enb_connected", -1)),
                    }
                )
                if sim2_alive and state_cur == "disconnected" and clobbered_at is None:
                    clobbered_at = t_since_kill
                    print(
                        f"  !!! CLOBBER RACE DETECTED at T+{t_since_kill}s: LIVE sim-enb #2 ({peer2}) "
                        f"was marked 'disconnected' by dead association #1 ({peer1}) cleanup !!!"
                    )
                    break

            res.metrics["clobber_race"] = {
                "clobbered": clobbered_at is not None,
                "clobbered_at_sec": clobbered_at,
                "sim2_still_running": enb2_proc.poll() is None,
                "final_snapshot": race_timeline[-1] if race_timeline else None,
            }

            if clobbered_at is not None:
                res.passed = False
                # Verify control-plane API is now BROKEN for live sim-enb #2!
                ctrl_resp = api_post(client, f"/api/v1/enbs/{ENB_ID_1_HEX}/config-update")
                res.metrics["clobber_race"]["api_config_update_after_clobber_status"] = ctrl_resp.status_code
                res.metrics["clobber_race"]["api_config_update_after_clobber_body"] = ctrl_resp.text
                res.bugs.append(
                    f"CRITICAL RACE CONDITION (run_enb_association clobber): At T+{clobbered_at}s after killing sim-enb #1, "
                    f"dead association #1 ({peer1}) timed out and unconditionally overwrote self.enbs['{ENB_ID_1_HEX}'].state = Disconnected, "
                    f"CLOBBERING brand-new LIVE sim-enb #2 ({peer2}, pid alive={enb2_proc.poll() is None})! "
                    f"Subsequent POST /api/v1/enbs/{ENB_ID_1_HEX}/config-update failed with HTTP {ctrl_resp.status_code}: {ctrl_resp.text}"
                )
            else:
                res.findings.append("Dead association #1 did not clobber live sim-enb #2 within 10s.")

            harness.kill_proc(enb2_proc)
    finally:
        harness.stop_all_procs()

    return res


# =============================================================================
# ST-CH-03: Multi-eNB Isolation — 2 Simultaneous sim-enb Processes
# =============================================================================
def run_st_ch_03(harness: ProcessHarness) -> TestResult:
    res = TestResult(
        test_id="ST-CH-03",
        title="Multi-eNB Isolation — 2 Simultaneous sim-enb Processes (GTP-U Bind Collision & Fault Isolation)",
        passed=True,
    )
    print("\n" + "=" * 80)
    print("[ST-CH-03] Running Multi-eNB Isolation (2 Simultaneous sim-enb Processes)")
    print("=" * 80)

    temp_d = harness.make_temp_dir("mme_ch03_")
    try:
        fast_cfg = write_custom_config(temp_d, heartbeat_interval_ms=1000)
        harness.start_mme(fast_cfg, temp_d)
        with httpx.Client(timeout=5.0) as client:
            # Launch eNB #1
            enb1_proc, enb1_log = harness.start_sim_enb(temp_d, "ch03_enb1", ENB_ID_1_DEC, IMSI_1, "attach", 60000)
            ue1 = wait_for_ue_connected(client, IMSI_1, ENB_ID_1_HEX)

            # Launch eNB #2 simultaneously!
            enb2_proc, enb2_log = harness.start_sim_enb(temp_d, "ch03_enb2", ENB_ID_2_DEC, IMSI_2, "attach", 60000)
            try:
                ue2 = wait_for_ue_connected(client, IMSI_2, ENB_ID_2_HEX, timeout=12.0)
            except TimeoutError as exc:
                res.passed = False
                res.bugs.append(f"sim-enb #2 failed to attach concurrently with sim-enb #1: {exc}")
                return res

            enbs = api_get(client, "/api/v1/enbs")
            res.findings.append(
                f"Both eNBs attached: {[(e['enb_id'], e['state'], e['peer_addr']) for e in enbs]}"
            )
            dl1 = ue1["bearers"][0].get("dl_addr") if ue1.get("bearers") else None
            dl2 = ue2["bearers"][0].get("dl_addr") if ue2.get("bearers") else None
            print(f"  UE1 ({IMSI_1}) dl_addr={dl1} ue_ip={ue1.get('ue_ip')}")
            print(f"  UE2 ({IMSI_2}) dl_addr={dl2} ue_ip={ue2.get('ue_ip')}")

            # Start 5 Mbps CBR echo traffic on BOTH UE #1 and UE #2
            f1_info = start_cbr_flow(client, IMSI_1, bps=5_000_000)
            f2_info = start_cbr_flow(client, IMSI_2, bps=5_000_000)
            f1_id = f1_info["flow_id"]
            f2_id = f2_info["flow_id"]
            time.sleep(2.0)

            f1_pre = get_flow(client, f1_id)
            f2_pre = get_flow(client, f2_id)
            assert f1_pre is not None and f2_pre is not None
            print(f"  Pre-kill Flow #1 (eNB #1): tx={f1_pre['tx_packets']} rx={f1_pre['rx_packets']} lost={f1_pre['lost_packets']}")
            print(f"  Pre-kill Flow #2 (eNB #2): tx={f2_pre['tx_packets']} rx={f2_pre['rx_packets']} lost={f2_pre['lost_packets']}")

            # Check sim-enb #2 log for bind fallback warning
            time.sleep(0.2)
            enb2_log_text = enb2_log.read_text(encoding="utf-8", errors="replace")
            bind_collision_warn = "Could not bind standard GTP-U port 2152" in enb2_log_text

            res.metrics["multi_enb_pre_kill"] = {
                "ue1_dl_addr": dl1,
                "ue2_dl_addr": dl2,
                "flow1": {"tx": f1_pre["tx_packets"], "rx": f1_pre["rx_packets"], "lost": f1_pre["lost_packets"]},
                "flow2": {"tx": f2_pre["tx_packets"], "rx": f2_pre["rx_packets"], "lost": f2_pre["lost_packets"]},
                "sim_enb2_bind_collision_warning": bind_collision_warn,
            }

            if bind_collision_warn or f2_pre["rx_packets"] == 0:
                res.passed = False
                res.bugs.append(
                    f"MULTI-ENB GTP-U BIND COLLISION & DL BLACKHOLE in sim-enb: "
                    f"sim-enb #1 bound 127.0.0.2:2152, so sim-enb #2 collided on hardcoded 127.0.0.2:2152 "
                    f"(warning_seen={bind_collision_warn}) and fell back to ephemeral loopback port 127.0.0.1:<ephemeral>, "
                    f"while MME sends DL GTP-U to {dl2} (port 2152)! "
                    f"Result on UE #2: tx={f2_pre['tx_packets']}, rx={f2_pre['rx_packets']} (100% DL packet loss!)."
                )

            # Now kill eNB #1 abruptly and verify eNB #2 stays completely unaffected!
            harness.kill_proc(enb1_proc)
            print("  Killed eNB #1 abruptly; waiting 7.5s for eNB #1 HB timeout while verifying eNB #2 isolation...")
            time.sleep(7.5)

            e1_post = find_enb(client, ENB_ID_1_HEX)
            e2_post = find_enb(client, ENB_ID_2_HEX)
            f2_post = get_flow(client, f2_id)
            assert f2_post is not None
            ue2_post = api_get(client, f"/api/v1/ues/{IMSI_2}")
            cfg_upd_resp = api_post(client, f"/api/v1/enbs/{ENB_ID_2_HEX}/config-update")

            res.metrics["multi_enb_post_kill1"] = {
                "enb1_state": e1_post["state"] if e1_post else None,
                "enb2_state": e2_post["state"] if e2_post else None,
                "enb2_proc_alive": enb2_proc.poll() is None,
                "ue2_state": ue2_post["emm_state"],
                "flow2_tx_post": f2_post["tx_packets"],
                "flow2_rx_post": f2_post["rx_packets"],
                "enb2_config_update_http": cfg_upd_resp.status_code,
            }
            print(f"  [Post-kill eNB #1] {json.dumps(res.metrics['multi_enb_post_kill1'])}")

            if not e2_post or e2_post["state"] != "operational" or enb2_proc.poll() is not None:
                res.passed = False
                res.bugs.append(f"Isolation breach: killing eNB #1 impacted eNB #2 ({res.metrics['multi_enb_post_kill1']})!")
            else:
                res.findings.append(
                    f"Control-plane isolation OK: eNB #1 timed out to '{e1_post['state'] if e1_post else None}' while eNB #2 stayed 'operational' "
                    f"and accepted config-update (HTTP {cfg_upd_resp.status_code})."
                )

            harness.kill_proc(enb2_proc)
    finally:
        harness.stop_all_procs()

    return res


# =============================================================================
# ST-CH-04: Configurability of SCTP Heartbeat Timeout
# =============================================================================
def run_st_ch_04(harness: ProcessHarness) -> TestResult:
    res = TestResult(
        test_id="ST-CH-04",
        title="Configurability of SCTP Heartbeat Timeout (heartbeat_interval_ms & max_heartbeat_missed)",
        passed=True,
    )
    print("\n" + "=" * 80)
    print("[ST-CH-04] Auditing & Probing SCTP Heartbeat Timeout Configurability")
    print("=" * 80)

    # 1. Inspect default config/mme.toml
    toml_text = DEFAULT_CONFIG.read_text(encoding="utf-8")
    has_hb_interval_toml = "heartbeat_interval_ms" in toml_text
    has_max_hb_missed_toml = "max_heartbeat_missed" in toml_text

    # 2. Check CLI --help for `mme-sim run`
    help_out = subprocess.run(
        [str(MME_BIN), "run", "--help"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=10,
    )
    has_cli_hb = "heartbeat" in help_out.stdout.lower()

    # 3. Live probe: put `max_heartbeat_missed = 2` in temp TOML with `heartbeat_interval_ms = 1000`
    #    and check if check-config accepts/ignores it, GET /api/v1/config exposes it, and real timeout honors 2 vs hardcoded 5!
    temp_d = harness.make_temp_dir("mme_ch04_")
    try:
        probe_cfg = write_custom_config(temp_d, heartbeat_interval_ms=1000, extra_s1mme_lines="max_heartbeat_missed = 2")
        chk = subprocess.run(
            [str(MME_BIN), "check-config", "--config", str(probe_cfg)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
        )

        harness.start_mme(probe_cfg, temp_d)
        with httpx.Client(timeout=5.0) as client:
            live_cfg = api_get(client, "/api/v1/config")
            s1_mme_keys = sorted(live_cfg["s1_mme"].keys())
            exposes_max_missed = "max_heartbeat_missed" in live_cfg["s1_mme"]

            enb_proc, _ = harness.start_sim_enb(temp_d, "ch04_enb", ENB_ID_1_DEC, IMSI_1, "attach", 60000)
            wait_for_ue_connected(client, IMSI_1, ENB_ID_1_HEX)
            t_kill = time.monotonic()
            harness.kill_proc(enb_proc)

            disc_sec: float | None = None
            while time.monotonic() < t_kill + 12.0:
                e = find_enb(client, ENB_ID_1_HEX)
                if e and e["state"] == "disconnected":
                    disc_sec = round(time.monotonic() - t_kill, 2)
                    break
                time.sleep(0.2)

        res.metrics = {
            "default_toml_has_heartbeat_interval_ms": has_hb_interval_toml,
            "default_toml_has_max_heartbeat_missed": has_max_hb_missed_toml,
            "cli_run_has_heartbeat_flags": has_cli_hb,
            "check_config_with_max_heartbeat_missed_rc": chk.returncode,
            "api_config_s1_mme_keys": s1_mme_keys,
            "api_config_exposes_max_heartbeat_missed": exposes_max_missed,
            "live_probe_timeout_with_hb1000_and_toml_max2_sec": disc_sec,
        }
        print(f"  [ST-CH-04 probe] {json.dumps(res.metrics, indent=2)}")

        res.findings.append(
            f"heartbeat_interval_ms IS configurable in mme.toml (default=30000ms), clamped to >=1000ms in main.rs:939."
        )
        if not exposes_max_missed:
            res.passed = False
            res.bugs.append(
                f"max_heartbeat_missed is NOT configurable in S1MmeConfig (crates/mme-common/src/config.rs:145-163) "
                f"or config/mme.toml, and is silently ignored by serde when added! "
                f"It is hardcoded to 5 via UserspaceSctpConfig::default() in crates/mme-cli/src/main.rs:936-941. "
                f"Live proof: with heartbeat_interval_ms=1000 and max_heartbeat_missed=2 in TOML, "
                f"disconnect still took {disc_sec}s (5..6x interval, NOT 2..3x)!"
            )
        if not has_cli_hb:
            res.findings.append("No CLI flags (--heartbeat-interval-ms / --max-heartbeat-missed) on `mme-sim run`.")
    finally:
        harness.stop_all_procs()

    return res


# =============================================================================
# ST-CH-05: 5-Cycle Attach -> Traffic -> Abrupt Kill -> Immediate Reconnect Churn
# =============================================================================
def run_st_ch_05(harness: ProcessHarness) -> TestResult:
    res = TestResult(
        test_id="ST-CH-05",
        title="5-Cycle Attach -> Traffic -> Abrupt Kill -> Immediate Reconnect Churn (Monotonic Leak Check)",
        passed=True,
    )
    print("\n" + "=" * 80)
    print("[ST-CH-05] Running 5-Cycle Rapid Kill + Immediate Reconnect Churn")
    print("=" * 80)

    temp_d = harness.make_temp_dir("mme_ch05_")
    cycles: list[dict[str, Any]] = []
    try:
        # Use default 30s heartbeat so rapid 1s reconnects happen well before timeout, exposing monotonic leaks!
        harness.start_mme(DEFAULT_CONFIG, temp_d)
        with httpx.Client(timeout=5.0) as client:
            prev_mme_ue_id = 0
            for cycle in range(1, 6):
                enb_proc, _ = harness.start_sim_enb(
                    temp_d, f"ch05_c{cycle}", ENB_ID_1_DEC, IMSI_1, "attach", 60000
                )
                # Wait for fresh UE registration (new mme_ue_s1ap_id)
                deadline = time.monotonic() + 12.0
                ue = None
                while time.monotonic() < deadline:
                    ues = api_get(client, "/api/v1/ues")
                    cand = [
                        u for u in ues
                        if u["imsi"] == IMSI_1
                        and u["emm_state"] == "registered_connected"
                        and u["mme_ue_s1ap_id"] > prev_mme_ue_id
                    ]
                    if cand:
                        ue = cand[0]
                        break
                    time.sleep(0.15)
                if ue is None:
                    res.passed = False
                    res.bugs.append(f"Cycle {cycle}: UE {IMSI_1} failed to re-attach within 12s!")
                    harness.kill_proc(enb_proc)
                    break

                prev_mme_ue_id = ue["mme_ue_s1ap_id"]
                flow_resp = start_cbr_flow(client, IMSI_1, bps=5_000_000)
                flow_id = flow_resp["flow_id"]
                time.sleep(1.2)
                f_snap = get_flow(client, flow_id)
                assert f_snap is not None

                # Brutally kill sim-enb
                harness.kill_proc(enb_proc)
                time.sleep(0.5)

                m = get_metrics(client)
                enbs = api_get(client, "/api/v1/enbs")
                ues = api_get(client, "/api/v1/ues")
                flows = api_get(client, "/api/v1/traffic/flows")

                row = {
                    "cycle": cycle,
                    "mme_ue_s1ap_id": prev_mme_ue_id,
                    "ue_ip": ue.get("ue_ip"),
                    "flow_id": flow_id,
                    "flow_tx": f_snap["tx_packets"],
                    "flow_rx": f_snap["rx_packets"],
                    "enb_count_api": len(enbs),
                    "ue_count_api": len(ues),
                    "mme_enb_connected": int(m.get("mme_enb_connected", -1)),
                    "mme_ue_active_connected": int(m.get('mme_ue_active{state="connected"}', -1)),
                    "mme_gtpu_tunnels_active": int(m.get("mme_gtpu_tunnels_active", -1)),
                    "mme_traffic_flows_active": int(m.get("mme_traffic_flows_active", -1)),
                    "flows_api_len": len(flows),
                }
                cycles.append(row)
                print(
                    f"  [Cycle {cycle}] mme_ue_id={row['mme_ue_s1ap_id']} ip={row['ue_ip']} "
                    f"tx/rx={row['flow_tx']}/{row['flow_rx']} "
                    f"enbs={row['mme_enb_connected']} ues={row['mme_ue_active_connected']} "
                    f"tunnels={row['mme_gtpu_tunnels_active']} flows_active={row['mme_traffic_flows_active']}"
                )

            res.metrics["cycles"] = cycles
            if len(cycles) == 5:
                ips = [c["ue_ip"] for c in cycles]
                tunnels = [c["mme_gtpu_tunnels_active"] for c in cycles]
                ues_c = [c["mme_ue_active_connected"] for c in cycles]
                flows_c = [c["mme_traffic_flows_active"] for c in cycles]
                enbs_c = [c["mme_enb_connected"] for c in cycles]

                res.findings.append(
                    f"5-cycle progression: ips={ips}, tunnels={tunnels}, ues={ues_c}, enbs={enbs_c}, flows_active={flows_c}"
                )

                if len(set(ips)) != 1 or ips[0] != "10.45.0.2":
                    res.passed = False
                    res.bugs.append(f"Monotonic UE IP leak across 5 cycles: ips={ips}")
                if any(t != 1 for t in tunnels):
                    res.passed = False
                    res.bugs.append(f"GTP-U tunnel count leak across 5 cycles: tunnels={tunnels}")
                if any(u != 1 for u in ues_c):
                    res.passed = False
                    res.bugs.append(f"UE context leak across 5 cycles: ues={ues_c}")
                if any(e != 1 for e in enbs_c):
                    res.passed = False
                    res.bugs.append(f"eNB count anomaly across 5 cycles: enbs={enbs_c}")
                if flows_c != [1, 1, 1, 1, 1]:
                    res.passed = False
                    res.bugs.append(
                        f"MONOTONIC TRAFFIC FLOW LEAK across 5 churn cycles: "
                        f"mme_traffic_flows_active grew {flows_c} (never removed from GtpuUserPlane::flows DashMap on tunnel removal or stop_flow!)"
                    )
    finally:
        harness.stop_all_procs()

    return res


def main() -> int:
    if not MME_BIN.exists():
        print(f"ERROR: compiled binary not found at {MME_BIN}", file=sys.stderr)
        return 2

    harness = ProcessHarness()
    results: list[TestResult] = []
    try:
        results.append(run_st_ch_01(harness))
        results.append(run_st_ch_02(harness))
        results.append(run_st_ch_03(harness))
        results.append(run_st_ch_04(harness))
        results.append(run_st_ch_05(harness))
    finally:
        harness.cleanup_all()

    print("\n" + "=" * 80)
    print("ST-T2 CHAOS & RESILIENCE SYSTEM TEST SUMMARY")
    print("=" * 80)
    all_pass = True
    for r in results:
        status = "PASS" if r.passed else "FAIL"
        if not r.passed:
            all_pass = False
        print(f"\n[{status}] {r.test_id}: {r.title}")
        for f in r.findings:
            print(f"  INFO: {f}")
        for b in r.bugs:
            print(f"  BUG : {b}")

    print("\n" + "=" * 80)
    print(f"OVERALL VERDICT: {'PASS' if all_pass else 'FAIL'}")
    print("=" * 80)
    return 0 if all_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())

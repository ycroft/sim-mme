#!/usr/bin/env python3
"""Third-party Wireshark `tshark` cross-verification tool for `mme-simulator`.

Pure Python 3.13 standard library (zero external dependencies).

Supports:
  1. Suite 1 (default): Golden vector cross-dissection from:
       - kb/vectors/s1ap/s1ap_golden.json   (Eth+IPv4+SCTP[LE CRC32c, PPID=18]+S1AP)
       - kb/vectors/nas/nas_golden.json     (DLT_USER0=147 -> nas-eps)
       - kb/vectors/gtpu/gtpu_golden.json   (Eth+IPv4+UDP[:2152]+GTP-U)
  2. Suite 2:
       - `--pcap <file.pcapng>`: Dissects every packet in a Rust `mme-pcap` PCAPNG file
         across all 3 virtual interfaces (`s1-mme`, `nas-plain`, `s1-u`).
       - `--vectors-json <file.json>`: Dissects a custom JSON manifest of live Rust-encoded
         S1AP / NAS / GTP-U / SCTP hex vectors (e.g. full 21-PDU S1AP matrix).
  3. `--check-mcp`: Verifies `kb/tools/kb_mcp_server.py` `decode_hex_with_tshark` live.

Fails with non-zero exit code if ANY packet has:
  - `_ws.malformed` (or `Malformed Packet` in `tshark -V`)
  - `_ws.expert` with severity Error (8388608) or Warning (6291456)
  - Missing expected protocol layer (`s1ap`, `nas-eps`, `gtp`, `sctp`)
  - Invalid checksum (`ip.checksum.status != 1`, `sctp.checksum.status != 1`, `udp.checksum.status != 1`)
  - Mismatched procedure code, NAS message type, GTP-U message type, or TEID.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_KB_VECTORS = REPO_ROOT / "kb" / "vectors"

LINKTYPE_ETHERNET = 1
LINKTYPE_USER0 = 147

# Wireshark expert severity numeric constants (proto.h PI_SEVERITY_MASK)
EXPERT_SEVERITY_ERROR = 0x00800000  # 8388608
EXPERT_SEVERITY_WARN = 0x00600000   # 6291456
EXPERT_SEVERITY_NOTE = 0x00400000   # 4194304
EXPERT_SEVERITY_CHAT = 0x00200000   # 2097152

UAT_USER0_NAS_EPS = 'uat:user_dlts:"User 0 (DLT=147)","nas-eps","0","","0",""'

# ---------------------------------------------------------------------------
# Pure-Python checksum & synthetic packet builders (RFC 791 / 768 / 4960)
# ---------------------------------------------------------------------------

def _build_crc32c_table() -> list[int]:
    """Build Castagnoli CRC32c lookup table (polynomial 0x82F63B78, reflected)."""
    poly = 0x82F63B78
    table: list[int] = []
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ poly
            else:
                crc >>= 1
        table.append(crc)
    return table


_CRC32C_TABLE = _build_crc32c_table()


def crc32c(data: bytes) -> int:
    """Compute Castagnoli CRC32c (RFC 4960 Appendix B / RFC 3309).

    Self-test: crc32c(b"123456789") == 0xE3069283.
    """
    crc = 0xFFFFFFFF
    table = _CRC32C_TABLE
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def internet_checksum(data: bytes) -> int:
    """Compute RFC 1071 one's-complement 16-bit Internet checksum."""
    if len(data) % 2 == 1:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def udp_ipv4_checksum(src_ip: bytes, dst_ip: bytes, udp_segment: bytes) -> int:
    """Compute RFC 768 UDP checksum over IPv4 pseudo-header + UDP segment."""
    pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, 17, len(udp_segment))
    cksum = internet_checksum(pseudo + udp_segment)
    return 0xFFFF if cksum == 0 else cksum


def _mac_from_ipv4(ip_bytes: bytes) -> bytes:
    return b"\x02\x00" + ip_bytes


def build_eth_ipv4(src_ip_str: str, dst_ip_str: str, proto: int, l4_payload: bytes, ip_id: int = 1) -> bytes:
    """Wrap an L4 payload in Ethernet II + IPv4 with valid RFC 791 checksum."""
    src_ip = ipaddress.IPv4Address(src_ip_str).packed
    dst_ip = ipaddress.IPv4Address(dst_ip_str).packed
    eth = _mac_from_ipv4(dst_ip) + _mac_from_ipv4(src_ip) + struct.pack("!H", 0x0800)

    total_len = 20 + len(l4_payload)
    ip_hdr_zero = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0x00,
        total_len,
        ip_id & 0xFFFF,
        0x4000,  # Don't Fragment
        64,      # TTL
        proto,
        0,       # checksum placeholder
        src_ip,
        dst_ip,
    )
    cksum = internet_checksum(ip_hdr_zero)
    ip_hdr = ip_hdr_zero[:10] + struct.pack("!H", cksum) + ip_hdr_zero[12:]
    return eth + ip_hdr + l4_payload


def wrap_s1ap_eth_ipv4_sctp(
    s1ap_payload: bytes,
    *,
    src_ip: str = "10.0.0.2",
    dst_ip: str = "10.0.0.1",
    src_port: int = 36412,
    dst_port: int = 36412,
    vtag: int = 0x12345678,
    tsn: int = 1,
    stream_id: int = 0,
    ssn: int = 0,
    ppid: int = 18,
) -> bytes:
    """Wrap raw S1AP APER bytes in Eth + IPv4 + SCTP (DATA B=1,E=1, PPID=18, LE CRC32c)."""
    chunk_len = 16 + len(s1ap_payload)
    pad = (4 - (chunk_len % 4)) % 4
    data_chunk = (
        struct.pack("!BBHIHHI", 0x00, 0x03, chunk_len, tsn, stream_id, ssn, ppid)
        + s1ap_payload
        + (b"\x00" * pad)
    )
    sctp_zero = struct.pack("!HHI", src_port, dst_port, vtag) + b"\x00\x00\x00\x00" + data_chunk
    crc = crc32c(sctp_zero)
    sctp_pkt = sctp_zero[:8] + struct.pack("<I", crc) + sctp_zero[12:]
    return build_eth_ipv4(src_ip, dst_ip, 132, sctp_pkt, ip_id=tsn)


def wrap_raw_sctp_eth_ipv4(
    sctp_packet: bytes,
    *,
    src_ip: str = "10.0.0.2",
    dst_ip: str = "10.0.0.1",
    ip_id: int = 1,
) -> bytes:
    """Wrap an already-encoded SCTP packet in Eth + IPv4 (proto=132)."""
    return build_eth_ipv4(src_ip, dst_ip, 132, sctp_packet, ip_id=ip_id)


def wrap_gtpu_eth_ipv4_udp(
    gtpu_payload: bytes,
    *,
    src_ip: str = "10.10.0.2",
    dst_ip: str = "10.10.0.1",
    src_port: int = 2152,
    dst_port: int = 2152,
    ip_id: int = 1,
) -> bytes:
    """Wrap raw GTPv1-U bytes in Eth + IPv4 + UDP(:2152) with valid RFC 768 checksum."""
    src_b = ipaddress.IPv4Address(src_ip).packed
    dst_b = ipaddress.IPv4Address(dst_ip).packed
    udp_len = 8 + len(gtpu_payload)
    udp_zero = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + gtpu_payload
    cksum = udp_ipv4_checksum(src_b, dst_b, udp_zero)
    udp_pkt = udp_zero[:6] + struct.pack("!H", cksum) + udp_zero[8:]
    return build_eth_ipv4(src_ip, dst_ip, 17, udp_pkt, ip_id=ip_id)


def write_libpcap(path: Path, linktype: int, frames: list[bytes]) -> None:
    """Write a standard little-endian libpcap v2.4 file containing `frames`."""
    chunks = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)]
    for idx, frame in enumerate(frames):
        chunks.append(struct.pack("<IIII", 1700000000 + idx, 0, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))


# ---------------------------------------------------------------------------
# TShark discovery, invocation, and recursive JSON inspection
# ---------------------------------------------------------------------------

def discover_tshark(explicit: str | None = None) -> str:
    """Locate tshark binary on PATH or standard Windows install paths."""
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return str(p)
        raise FileNotFoundError(f"Specified tshark path not found: {explicit}")
    found = shutil.which("tshark")
    if found:
        return found
    for cand in (
        Path(r"C:\Program Files\Wireshark\tshark.exe"),
        Path(r"C:\Program Files (x86)\Wireshark\tshark.exe"),
    ):
        if cand.is_file():
            return str(cand)
    raise FileNotFoundError("tshark executable not found on PATH or standard Wireshark install directories")


def get_tshark_version(tshark_bin: str) -> str:
    proc = subprocess.run([tshark_bin, "--version"], capture_output=True, text=True, check=True, timeout=15)
    first_line = proc.stdout.splitlines()[0] if proc.stdout else "unknown"
    return first_line.strip()


def _preserve_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Preserve duplicate keys in Wireshark `-T json` objects (e.g., repeated IEs, outer+inner NAS/IP)."""
    result: dict[str, Any] = {}
    for k, v in pairs:
        if k in result:
            existing = result[k]
            if isinstance(existing, list) and existing and existing[0] == "__WS_DUP__":
                existing.append(v)
            else:
                result[k] = ["__WS_DUP__", existing, v]
        else:
            result[k] = v
    return result


def _unwrap_values(val: Any) -> list[Any]:
    if isinstance(val, list) and val and val[0] == "__WS_DUP__":
        return val[1:]
    return [val]


def run_tshark(
    tshark_bin: str,
    pcap_path: Path,
    *,
    enable_user0_nas: bool = True,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Run BOTH `tshark -r <pcap> -T json` and `tshark -r <pcap> -V` with strict checksum verification."""
    common_prefs = [
        "-o", "ip.check_checksum:TRUE",
        "-o", "udp.check_checksum:TRUE",
        "-o", "sctp.checksum:crc-32c",
        "-o", "nas-eps.null_decipher:FALSE",
    ]
    if enable_user0_nas:
        common_prefs.extend(["-o", UAT_USER0_NAS_EPS])

    cmd_json = [tshark_bin, "-r", str(pcap_path), *common_prefs, "-T", "json"]
    proc_json = subprocess.run(cmd_json, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    if proc_json.returncode != 0:
        raise RuntimeError(f"tshark -T json failed (rc={proc_json.returncode}): {proc_json.stderr.strip()}")
    packets_json: list[dict[str, Any]] = (
        json.loads(proc_json.stdout, object_pairs_hook=_preserve_duplicate_keys)
        if proc_json.stdout.strip()
        else []
    )

    cmd_verbose = [tshark_bin, "-r", str(pcap_path), *common_prefs, "-V"]
    proc_verbose = subprocess.run(cmd_verbose, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    if proc_verbose.returncode != 0:
        raise RuntimeError(f"tshark -V failed (rc={proc_verbose.returncode}): {proc_verbose.stderr.strip()}")

    # Split `tshark -V` output by Frame boundaries ("Frame 1: ...")
    verbose_blocks = _split_verbose_frames(proc_verbose.stdout)
    return packets_json, verbose_blocks


def _split_verbose_frames(verbose_text: str) -> list[str]:
    if not verbose_text.strip():
        return []
    # In PCAPNG captures with opt_comment, tshark -V prints "Packet comments" immediately
    # before "Frame N:", separated from the previous frame by a blank line.
    parts = re.split(r"(?:\r?\n){2,}(?=(?:Packet comments\r?\n|Frame \d+:))", verbose_text.strip())
    return [p.strip() for p in parts if p.strip()]


def collect_fields(obj: Any, target_key: str, out: list[Any] | None = None) -> list[Any]:
    """Recursively collect all values for `target_key` anywhere inside a Wireshark JSON dict/list."""
    if out is None:
        out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            for item in _unwrap_values(v):
                if k == target_key:
                    out.append(item)
                collect_fields(item, target_key, out)
    elif isinstance(obj, list):
        start = 1 if (obj and obj[0] == "__WS_DUP__") else 0
        for item in obj[start:]:
            collect_fields(item, target_key, out)
    return out


def collect_fields_any(obj: Any, target_keys: tuple[str, ...]) -> list[Any]:
    """Recursively collect values matching any key in `target_keys`."""
    out: list[Any] = []
    for k in target_keys:
        collect_fields(obj, k, out)
    return out


def collect_experts(obj: Any, path: str = "", out: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Recursively collect all `_ws.expert` blocks along with their JSON path."""
    if out is None:
        out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            child_path = f"{path}.{k}" if path else k
            for item in _unwrap_values(v):
                if k == "_ws.expert" and isinstance(item, dict):
                    sev_raw = item.get("_ws.expert.severity", "0")
                    try:
                        sev_int = int(str(sev_raw), 0)
                    except ValueError:
                        sev_int = 0
                    out.append(
                        {
                            "path": path,
                            "message": item.get("_ws.expert.message", ""),
                            "severity": sev_int,
                            "group": item.get("_ws.expert.group", ""),
                            "raw": item,
                        }
                    )
                else:
                    collect_experts(item, child_path, out)
    elif isinstance(obj, list):
        start = 1 if (obj and obj[0] == "__WS_DUP__") else 0
        for idx, item in enumerate(obj[start:]):
            collect_experts(item, f"{path}[{idx}]", out)
    return out


def has_malformed(layers: dict[str, Any], verbose_text: str) -> list[str]:
    """Detect `_ws.malformed` in JSON or `Malformed Packet` / `Dissector bug` in `-V`."""
    hits: list[str] = []
    if "_ws.malformed" in layers or collect_fields(layers, "_ws.malformed"):
        hits.append("_ws.malformed present in JSON layers")
    for pattern in (
        r"\[Malformed Packet[^\]]*\]",
        r"Dissector bug",
        r"PER:.*error",
        r"Unimplemented",
    ):
        m = re.search(pattern, verbose_text, flags=re.IGNORECASE)
        if m:
            hits.append(f"tshark -V matched: {m.group(0)}")
    return hits


def _is_benign_synthetic_expert(expert: dict[str, Any]) -> bool:
    """Return True ONLY for known harmless synthetic framing notes (never Errors/PER/NAS/GTP issues)."""
    # We strictly do NOT suppress any Error or any S1AP/NAS/GTP/PER Warning!
    # Only allow completely benign synthetic capture notes if severity < Warning.
    return expert["severity"] < EXPERT_SEVERITY_WARN


@dataclass
class CheckResult:
    name: str
    protocol: str
    passed: bool
    hex_data: str = ""
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    summary: str = ""
    verbose_snippet: str = ""


def _inspect_common_packet(
    layers: dict[str, Any],
    verbose_text: str,
    *,
    expect_ip_checksum: bool,
    expect_sctp_checksum: bool,
    expect_udp_checksum: bool,
) -> tuple[list[str], list[str]]:
    """Run universal Wireshark malformed, expert Error/Warning, and L3/L4 checksum checks."""
    errors: list[str] = []
    notes: list[str] = []

    errors.extend(has_malformed(layers, verbose_text))

    for exp in collect_experts(layers):
        sev = exp["severity"]
        msg = exp["message"]
        epath = exp["path"]
        if sev >= EXPERT_SEVERITY_ERROR:
            errors.append(f"_ws.expert ERROR at {epath}: {msg}")
        elif sev >= EXPERT_SEVERITY_WARN:
            errors.append(f"_ws.expert WARNING at {epath}: {msg}")
        elif not _is_benign_synthetic_expert(exp):
            notes.append(f"_ws.expert NOTE at {epath}: {msg}")

    if expect_ip_checksum:
        ip_statuses = collect_fields(layers, "ip.checksum.status")
        if not ip_statuses:
            errors.append("missing ip.checksum.status (IPv4 checksum verification did not run)")
        else:
            # Verify outer (and any inner G-PDU) IPv4 checksums are all "1" (Good)
            for idx, st in enumerate(ip_statuses):
                if str(st) != "1":
                    errors.append(f"ip.checksum.status[{idx}]={st} (expected 1=Good)")

    if expect_sctp_checksum:
        sctp_statuses = collect_fields(layers, "sctp.checksum.status")
        if not sctp_statuses:
            errors.append("missing sctp.checksum.status (SCTP CRC32c verification did not run)")
        elif any(str(st) != "1" for st in sctp_statuses):
            errors.append(f"sctp.checksum.status={sctp_statuses} (expected ['1'])")

    if expect_udp_checksum:
        udp_statuses = collect_fields(layers, "udp.checksum.status")
        if not udp_statuses:
            errors.append("missing udp.checksum.status (UDP checksum verification did not run)")
        else:
            # Note: inner G-PDU UDP may have checksum=0 (unverified, status=2) or valid (1),
            # outer UDP MUST be 1 (Good), and NO UDP layer may have status=0 (Bad).
            if str(udp_statuses[0]) != "1":
                errors.append(f"outer udp.checksum.status={udp_statuses[0]} (expected 1=Good)")
            for idx, st in enumerate(udp_statuses[1:], start=1):
                if str(st) == "0":
                    errors.append(f"inner udp.checksum.status[{idx}]=0 (Bad)")

    # Also fail if any inner ICMP checksum is bad!
    icmp_statuses = collect_fields(layers, "icmp.checksum.status")
    for idx, st in enumerate(icmp_statuses):
        if str(st) != "1":
            errors.append(f"icmp.checksum.status[{idx}]={st} (expected 1=Good)")

    return errors, notes


def verify_s1ap_vectors(
    tshark_bin: str,
    vectors: list[dict[str, Any]],
    *,
    verbose_all: bool = False,
) -> list[CheckResult]:
    """Wrap S1AP vectors into Eth+IPv4+SCTP(PPID=18) PCAP and cross-verify with tshark."""
    frames: list[bytes] = []
    for idx, vec in enumerate(vectors):
        raw = bytes.fromhex(vec["hex"])
        frames.append(wrap_s1ap_eth_ipv4_sctp(raw, tsn=idx + 1, ssn=idx))

    with tempfile.TemporaryDirectory(prefix="tshark_s1ap_") as tmp:
        pcap_path = Path(tmp) / "s1ap.pcap"
        write_libpcap(pcap_path, LINKTYPE_ETHERNET, frames)
        pkts, vblocks = run_tshark(tshark_bin, pcap_path, enable_user0_nas=False)

    if len(pkts) != len(vectors):
        raise RuntimeError(f"Expected {len(vectors)} dissected S1AP packets, got {len(pkts)}")

    results: list[CheckResult] = []
    for idx, (vec, pkt) in enumerate(zip(vectors, pkts)):
        vtext = vblocks[idx] if idx < len(vblocks) else ""
        layers = pkt.get("_source", {}).get("layers", {})
        errors, warnings = _inspect_common_packet(
            layers,
            vtext,
            expect_ip_checksum=True,
            expect_sctp_checksum=True,
            expect_udp_checksum=False,
        )

        if "s1ap" not in layers:
            errors.append("missing 's1ap' protocol layer in tshark dissection")
        else:
            proc_codes = collect_fields(layers["s1ap"], "s1ap.procedureCode")
            expected_pc = vec.get("procedure_code")
            if expected_pc is not None:
                if not proc_codes:
                    errors.append(f"missing s1ap.procedureCode (expected {expected_pc})")
                elif str(proc_codes[0]) != str(expected_pc):
                    errors.append(f"s1ap.procedureCode={proc_codes[0]} != expected {expected_pc}")

            # Check outer S1AP-PDU choice if specified (Initiating=0, Successful=1, Unsuccessful=2)
            pdu_type = str(vec.get("pdu_type", ""))
            expected_choice: str | None = None
            if "InitiatingMessage" in pdu_type or vec.get("pdu_choice") == 0:
                expected_choice = "0"
            elif "SuccessfulOutcome" in pdu_type or vec.get("pdu_choice") == 1:
                expected_choice = "1"
            elif "UnsuccessfulOutcome" in pdu_type or vec.get("pdu_choice") == 2:
                expected_choice = "2"
            if expected_choice is not None:
                choices = collect_fields(layers["s1ap"], "s1ap.S1AP_PDU")
                if not choices:
                    errors.append(f"missing s1ap.S1AP_PDU choice (expected {expected_choice})")
                elif str(choices[0]) != expected_choice:
                    errors.append(f"s1ap.S1AP_PDU={choices[0]} != expected {expected_choice}")

            # Check optional expected field assertions (for rich Suite 2 vectors)
            for field_key, expected_val in (vec.get("expect_fields") or {}).items():
                actual_vals = collect_fields(layers, field_key)
                if not actual_vals:
                    errors.append(f"missing expected field '{field_key}' (expected {expected_val!r})")
                elif str(expected_val) not in [str(a) for a in actual_vals]:
                    errors.append(f"field '{field_key}'={actual_vals!r} does not contain {expected_val!r}")

        frame_protos = layers.get("frame", {}).get("frame.protocols", "")
        summary = f"protos={frame_protos}, procCode={collect_fields(layers.get('s1ap', {}), 's1ap.procedureCode')}"
        results.append(
            CheckResult(
                name=vec["name"],
                protocol="s1ap",
                passed=not errors,
                hex_data=vec["hex"],
                errors=errors,
                warnings=warnings,
                summary=summary,
                verbose_snippet=vtext if (errors or verbose_all) else "",
            )
        )
    return results


def verify_nas_vectors(
    tshark_bin: str,
    vectors: list[dict[str, Any]],
    *,
    verbose_all: bool = False,
) -> list[CheckResult]:
    """Wrap NAS vectors into DLT_USER0 (147) PCAP and cross-verify with tshark `nas-eps`."""
    frames = [bytes.fromhex(v["hex"]) for v in vectors]

    with tempfile.TemporaryDirectory(prefix="tshark_nas_") as tmp:
        pcap_path = Path(tmp) / "nas.pcap"
        write_libpcap(pcap_path, LINKTYPE_USER0, frames)
        pkts, vblocks = run_tshark(tshark_bin, pcap_path, enable_user0_nas=True)

    if len(pkts) != len(vectors):
        raise RuntimeError(f"Expected {len(vectors)} dissected NAS packets, got {len(pkts)}")

    results: list[CheckResult] = []
    for idx, (vec, pkt) in enumerate(zip(vectors, pkts)):
        vtext = vblocks[idx] if idx < len(vblocks) else ""
        layers = pkt.get("_source", {}).get("layers", {})
        errors, warnings = _inspect_common_packet(
            layers,
            vtext,
            expect_ip_checksum=False,
            expect_sctp_checksum=False,
            expect_udp_checksum=False,
        )

        if "nas-eps" not in layers:
            errors.append("missing 'nas-eps' protocol layer in tshark dissection")
        else:
            nas_layer = layers["nas-eps"]
            sec_hdr_expected = vec.get("security_header_type")
            if sec_hdr_expected is not None:
                sec_hdrs = collect_fields_any(
                    nas_layer, ("nas-eps.security_header_type", "nas_eps.security_header_type")
                )
                if not sec_hdrs:
                    errors.append(f"missing nas-eps.security_header_type (expected {sec_hdr_expected})")
                elif str(sec_hdrs[0]) != str(sec_hdr_expected):
                    errors.append(
                        f"nas-eps.security_header_type={sec_hdrs[0]} != expected {sec_hdr_expected}"
                    )

            # Parse expected message type hex if provided (e.g. "0x41 (Attach Request)" or int)
            msg_type_raw = vec.get("message_type")
            if msg_type_raw is not None:
                m_hex = re.search(r"0x([0-9a-fA-F]{2})", str(msg_type_raw))
                expected_mt: int | None = None
                if isinstance(msg_type_raw, int):
                    expected_mt = msg_type_raw
                elif m_hex:
                    expected_mt = int(m_hex.group(1), 16)
                if expected_mt is not None:
                    emm_types = collect_fields_any(
                        nas_layer, ("nas-eps.nas_msg_emm_type", "nas_eps.nas_msg_emm_type")
                    )
                    esm_types = collect_fields_any(
                        nas_layer, ("nas-eps.nas_msg_esm_type", "nas_eps.nas_msg_esm_type")
                    )
                    all_mt = [int(str(x), 0) for x in (*emm_types, *esm_types)]
                    if expected_mt not in all_mt:
                        errors.append(
                            f"expected NAS message type 0x{expected_mt:02x}, got emm={emm_types} esm={esm_types}"
                        )

            for field_key, expected_val in (vec.get("expect_fields") or {}).items():
                actual_vals = collect_fields(layers, field_key)
                if not actual_vals:
                    errors.append(f"missing expected field '{field_key}' (expected {expected_val!r})")
                elif str(expected_val) not in [str(a) for a in actual_vals]:
                    errors.append(f"field '{field_key}'={actual_vals!r} does not contain {expected_val!r}")

        emm_t = collect_fields_any(layers.get("nas-eps", {}), ("nas-eps.nas_msg_emm_type", "nas_eps.nas_msg_emm_type"))
        esm_t = collect_fields_any(layers.get("nas-eps", {}), ("nas-eps.nas_msg_esm_type", "nas_eps.nas_msg_esm_type"))
        sec_h = collect_fields_any(
            layers.get("nas-eps", {}), ("nas-eps.security_header_type", "nas_eps.security_header_type")
        )
        summary = f"sec_hdr={sec_h}, emm={emm_t}, esm={esm_t}"
        results.append(
            CheckResult(
                name=vec["name"],
                protocol="nas-eps",
                passed=not errors,
                hex_data=vec["hex"],
                errors=errors,
                warnings=warnings,
                summary=summary,
                verbose_snippet=vtext if (errors or verbose_all) else "",
            )
        )
    return results


def verify_gtpu_vectors(
    tshark_bin: str,
    vectors: list[dict[str, Any]],
    *,
    verbose_all: bool = False,
) -> list[CheckResult]:
    """Wrap GTP-U vectors into Eth+IPv4+UDP(:2152) PCAP and cross-verify with tshark `gtp`."""
    frames = [wrap_gtpu_eth_ipv4_udp(bytes.fromhex(v["hex"]), ip_id=i + 1) for i, v in enumerate(vectors)]

    with tempfile.TemporaryDirectory(prefix="tshark_gtpu_") as tmp:
        pcap_path = Path(tmp) / "gtpu.pcap"
        write_libpcap(pcap_path, LINKTYPE_ETHERNET, frames)
        pkts, vblocks = run_tshark(tshark_bin, pcap_path, enable_user0_nas=False)

    if len(pkts) != len(vectors):
        raise RuntimeError(f"Expected {len(vectors)} dissected GTP-U packets, got {len(pkts)}")

    results: list[CheckResult] = []
    for idx, (vec, pkt) in enumerate(zip(vectors, pkts)):
        vtext = vblocks[idx] if idx < len(vblocks) else ""
        layers = pkt.get("_source", {}).get("layers", {})
        errors, warnings = _inspect_common_packet(
            layers,
            vtext,
            expect_ip_checksum=True,
            expect_sctp_checksum=False,
            expect_udp_checksum=True,
        )

        if "gtp" not in layers:
            errors.append("missing 'gtp' protocol layer in tshark dissection")
        else:
            gtp_layer = layers["gtp"]
            expected_mt = vec.get("message_type")
            if expected_mt is not None:
                mts = collect_fields(gtp_layer, "gtp.message")
                if not mts:
                    errors.append(f"missing gtp.message (expected {expected_mt})")
                else:
                    actual_mt = int(str(mts[0]), 0)
                    if actual_mt != int(expected_mt):
                        errors.append(f"gtp.message={actual_mt} != expected {expected_mt}")

            expected_teid = vec.get("teid")
            if expected_teid is not None:
                teids = collect_fields(gtp_layer, "gtp.teid")
                exp_int = int(str(expected_teid), 16) if isinstance(expected_teid, str) else int(expected_teid)
                if not teids:
                    errors.append(f"missing gtp.teid (expected 0x{exp_int:08x})")
                elif int(str(teids[0]), 0) != exp_int:
                    errors.append(f"gtp.teid={teids[0]} != expected 0x{exp_int:08x}")

            for field_key, expected_val in (vec.get("expect_fields") or {}).items():
                actual_vals = collect_fields(layers, field_key)
                if not actual_vals:
                    errors.append(f"missing expected field '{field_key}' (expected {expected_val!r})")
                elif str(expected_val) not in [str(a) for a in actual_vals]:
                    errors.append(f"field '{field_key}'={actual_vals!r} does not contain {expected_val!r}")

        frame_protos = layers.get("frame", {}).get("frame.protocols", "")
        summary = (
            f"protos={frame_protos}, gtp.message={collect_fields(layers.get('gtp', {}), 'gtp.message')}, "
            f"gtp.teid={collect_fields(layers.get('gtp', {}), 'gtp.teid')}"
        )
        results.append(
            CheckResult(
                name=vec["name"],
                protocol="gtp",
                passed=not errors,
                hex_data=vec["hex"],
                errors=errors,
                warnings=warnings,
                summary=summary,
                verbose_snippet=vtext if (errors or verbose_all) else "",
            )
        )
    return results


def verify_sctp_vectors(
    tshark_bin: str,
    vectors: list[dict[str, Any]],
    *,
    verbose_all: bool = False,
) -> list[CheckResult]:
    """Wrap raw Rust-encoded SCTP packets into Eth+IPv4 PCAP and cross-verify with tshark `sctp`."""
    frames = [wrap_raw_sctp_eth_ipv4(bytes.fromhex(v["hex"]), ip_id=i + 1) for i, v in enumerate(vectors)]

    with tempfile.TemporaryDirectory(prefix="tshark_sctp_") as tmp:
        pcap_path = Path(tmp) / "sctp.pcap"
        write_libpcap(pcap_path, LINKTYPE_ETHERNET, frames)
        pkts, vblocks = run_tshark(tshark_bin, pcap_path, enable_user0_nas=False)

    if len(pkts) != len(vectors):
        raise RuntimeError(f"Expected {len(vectors)} dissected SCTP packets, got {len(pkts)}")

    results: list[CheckResult] = []
    for idx, (vec, pkt) in enumerate(zip(vectors, pkts)):
        vtext = vblocks[idx] if idx < len(vblocks) else ""
        layers = pkt.get("_source", {}).get("layers", {})
        errors, warnings = _inspect_common_packet(
            layers,
            vtext,
            expect_ip_checksum=True,
            expect_sctp_checksum=True,
            expect_udp_checksum=False,
        )
        if "sctp" not in layers:
            errors.append("missing 'sctp' protocol layer in tshark dissection")
        else:
            for field_key, expected_val in (vec.get("expect_fields") or {}).items():
                actual_vals = collect_fields(layers, field_key)
                if not actual_vals:
                    errors.append(f"missing expected field '{field_key}' (expected {expected_val!r})")
                elif str(expected_val) not in [str(a) for a in actual_vals]:
                    errors.append(f"field '{field_key}'={actual_vals!r} does not contain {expected_val!r}")

        chunk_types = collect_fields(layers.get("sctp", {}), "sctp.chunk_type")
        frame_protos = layers.get("frame", {}).get("frame.protocols", "")
        summary = f"protos={frame_protos}, chunk_types={chunk_types}"
        results.append(
            CheckResult(
                name=vec["name"],
                protocol="sctp",
                passed=not errors,
                hex_data=vec["hex"],
                errors=errors,
                warnings=warnings,
                summary=summary,
                verbose_snippet=vtext if (errors or verbose_all) else "",
            )
        )
    return results


def verify_pcapng_file(
    tshark_bin: str,
    pcap_path: Path,
    *,
    verbose_all: bool = False,
) -> list[CheckResult]:
    """Dissect and strictly audit every packet in a Rust-generated `.pcapng` file."""
    if not pcap_path.is_file():
        raise FileNotFoundError(f"PCAPNG file not found: {pcap_path}")

    pkts, vblocks = run_tshark(tshark_bin, pcap_path, enable_user0_nas=True)
    if not pkts:
        raise RuntimeError(f"PCAPNG file contains 0 packets: {pcap_path}")

    results: list[CheckResult] = []
    for idx, pkt in enumerate(pkts):
        vtext = vblocks[idx] if idx < len(vblocks) else ""
        layers = pkt.get("_source", {}).get("layers", {})
        frame = layers.get("frame", {})
        frame_num = frame.get("frame.number", str(idx + 1))
        iface_name = frame.get("frame.interface_name", frame.get("frame.interface_id", "?"))
        frame_protos = frame.get("frame.protocols", "")
        comment = ""
        pkt_comments = collect_fields(layers, "frame.comment")
        if pkt_comments:
            comment = str(pkt_comments[0])

        is_eth = "eth" in layers
        is_sctp = "sctp" in layers
        is_udp = "udp" in layers

        errors, warnings = _inspect_common_packet(
            layers,
            vtext,
            expect_ip_checksum=is_eth and "ip" in layers,
            expect_sctp_checksum=is_sctp,
            expect_udp_checksum=is_udp,
        )

        # Interface-specific protocol presence expectations
        proto_tag = "unknown"
        if iface_name == "s1-mme" or is_sctp:
            proto_tag = "s1ap"
            if "s1ap" not in layers:
                errors.append(f"s1-mme frame #{frame_num} missing 's1ap' layer (protos={frame_protos})")
        elif iface_name == "nas-plain" or "user_dlt" in frame_protos:
            proto_tag = "nas-eps"
            if "nas-eps" not in layers:
                errors.append(f"nas-plain frame #{frame_num} missing 'nas-eps' layer (protos={frame_protos})")
        elif iface_name == "s1-u" or is_udp:
            proto_tag = "gtp"
            if "gtp" not in layers:
                errors.append(f"s1-u frame #{frame_num} missing 'gtp' layer (protos={frame_protos})")

        details: list[str] = [f"if={iface_name}", f"protos={frame_protos}"]
        if "s1ap" in layers:
            pc = collect_fields(layers["s1ap"], "s1ap.procedureCode")
            ch = collect_fields(layers["s1ap"], "s1ap.S1AP_PDU")
            details.append(f"s1ap(choice={ch},proc={pc})")
        if "nas-eps" in layers:
            sh = collect_fields_any(
                layers["nas-eps"], ("nas-eps.security_header_type", "nas_eps.security_header_type")
            )
            emm = collect_fields_any(
                layers["nas-eps"], ("nas-eps.nas_msg_emm_type", "nas_eps.nas_msg_emm_type")
            )
            esm = collect_fields_any(
                layers["nas-eps"], ("nas-eps.nas_msg_esm_type", "nas_eps.nas_msg_esm_type")
            )
            details.append(f"nas(sec={sh},emm={emm},esm={esm})")
        if "gtp" in layers:
            gm = collect_fields(layers["gtp"], "gtp.message")
            gt = collect_fields(layers["gtp"], "gtp.teid")
            details.append(f"gtp(msg={gm},teid={gt})")
        if comment:
            details.append(f"comment={comment!r}")

        results.append(
            CheckResult(
                name=f"frame#{frame_num} [{iface_name}]",
                protocol=proto_tag,
                passed=not errors,
                errors=errors,
                warnings=warnings,
                summary=", ".join(details),
                verbose_snippet=vtext if (errors or verbose_all) else "",
            )
        )
    return results


def verify_mcp_decode_hex_with_tshark(kb_vectors_dir: Path) -> list[CheckResult]:
    """Verify `kb/tools/kb_mcp_server.py` `decode_hex_with_tshark` live against S1AP, NAS, and GTP-U."""
    kb_tools_dir = REPO_ROOT / "kb" / "tools"
    if str(kb_tools_dir) not in sys.path:
        sys.path.insert(0, str(kb_tools_dir))
    import kb_mcp_server  # type: ignore[import-not-found]

    svc = kb_mcp_server.KnowledgeBaseService()
    s1ap_vec = json.loads((kb_vectors_dir / "s1ap" / "s1ap_golden.json").read_text(encoding="utf-8"))["vectors"][0]
    nas_vec = json.loads((kb_vectors_dir / "nas" / "nas_golden.json").read_text(encoding="utf-8"))["vectors"][0]
    gtpu_vec = json.loads((kb_vectors_dir / "gtpu" / "gtpu_golden.json").read_text(encoding="utf-8"))["vectors"][0]

    cases = [
        ("mcp_s1ap_S1SetupRequest", "s1ap", s1ap_vec["hex"], "s1ap"),
        ("mcp_nas_AttachRequest", "nas-eps", nas_vec["hex"], "nas-eps"),
        ("mcp_gtp_EchoRequest", "gtp", gtpu_vec["hex"], "gtp"),
    ]
    results: list[CheckResult] = []
    for name, proto, hex_data, expected_layer in cases:
        res = svc.decode_hex_with_tshark(proto, hex_data)
        errors: list[str] = []
        if not res.get("available"):
            errors.append(f"decode_hex_with_tshark reported available=False: {res}")
        if "error" in res or res.get("returncode", 0) != 0:
            errors.append(f"decode_hex_with_tshark returned error: {res}")
        decoded = res.get("decoded")
        if not isinstance(decoded, list) or not decoded:
            errors.append(f"expected non-empty decoded packet list, got: {type(decoded).__name__}")
        else:
            layers = decoded[0].get("_source", {}).get("layers", {})
            if expected_layer not in layers:
                errors.append(f"missing '{expected_layer}' layer in MCP decoded output (keys={list(layers.keys())})")
            if "_ws.malformed" in layers or collect_fields(layers, "_ws.malformed"):
                errors.append("_ws.malformed found in MCP decoded output")
            for exp in collect_experts(layers):
                if exp["severity"] >= EXPERT_SEVERITY_WARN:
                    errors.append(f"_ws.expert sev={exp['severity']} at {exp['path']}: {exp['message']}")

        results.append(
            CheckResult(
                name=name,
                protocol=f"mcp:{proto}",
                passed=not errors,
                hex_data=hex_data,
                errors=errors,
                summary=f"available={res.get('available')}, byte_len={res.get('byte_len')}",
            )
        )
    return results


def print_results(title: str, results: list[CheckResult], *, show_verbose: bool = False) -> tuple[int, int]:
    passed = sum(1 for r in results if r.passed)
    failed = len(results) - passed
    print(f"\n=== {title} ({passed}/{len(results)} PASS, {failed} FAIL) ===")
    for r in results:
        status = "PASS" if r.passed else "FAIL"
        print(f"  [{status}] {r.protocol:8s} | {r.name} | {r.summary}")
        for w in r.warnings:
            print(f"         NOTE: {w}")
        for e in r.errors:
            print(f"         ERROR: {e}")
        if r.verbose_snippet and (not r.passed or show_verbose):
            if r.hex_data:
                print(f"         HEX: {r.hex_data}")
            print("         --- tshark -V ---")
            for line in r.verbose_snippet.splitlines():
                print(f"         {line}")
            print("         -----------------")
    return passed, failed


def main(argv: list[str] | None = None) -> int:
    # Sanity check CRC32c implementation against RFC 4960 Appendix B / Castagnoli check vector
    assert crc32c(b"123456789") == 0xE3069283, "CRC32c self-test failed!"

    parser = argparse.ArgumentParser(
        description="Wireshark tshark third-party dissector cross-verification for mme-simulator"
    )
    parser.add_argument(
        "--tshark",
        default=None,
        help="Explicit path to tshark executable (default: auto-discover on PATH or Wireshark dir)",
    )
    parser.add_argument(
        "--kb-vectors",
        type=Path,
        default=DEFAULT_KB_VECTORS,
        help="Path to kb/vectors directory (default: <repo>/kb/vectors)",
    )
    parser.add_argument(
        "--skip-golden",
        action="store_true",
        help="Skip Suite 1 (kb/vectors golden cross-verification)",
    )
    parser.add_argument(
        "--pcap",
        type=Path,
        action="append",
        default=[],
        help="Suite 2: Dissect and audit a Rust-generated .pcapng file (repeatable)",
    )
    parser.add_argument(
        "--vectors-json",
        type=Path,
        action="append",
        default=[],
        help="Suite 2: Dissect custom JSON manifest with {s1ap:[], nas:[], gtpu:[], sctp:[]} vectors (repeatable)",
    )
    parser.add_argument(
        "--check-mcp",
        action="store_true",
        help="Verify kb/tools/kb_mcp_server.py decode_hex_with_tshark live",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print full tshark -V output even for passing packets",
    )
    args = parser.parse_args(argv)

    tshark_bin = discover_tshark(args.tshark)
    version = get_tshark_version(tshark_bin)
    print(f"Using {version} ({tshark_bin})")

    total_pass = 0
    total_fail = 0

    if not args.skip_golden:
        s1ap_data = json.loads((args.kb_vectors / "s1ap" / "s1ap_golden.json").read_text(encoding="utf-8"))
        nas_data = json.loads((args.kb_vectors / "nas" / "nas_golden.json").read_text(encoding="utf-8"))
        gtpu_data = json.loads((args.kb_vectors / "gtpu" / "gtpu_golden.json").read_text(encoding="utf-8"))

        p, f = print_results(
            "Suite 1A: S1AP Golden Vectors (Eth+IPv4+SCTP[CRC32c,PPID=18]+S1AP)",
            verify_s1ap_vectors(tshark_bin, s1ap_data["vectors"], verbose_all=args.verbose),
            show_verbose=args.verbose,
        )
        total_pass += p
        total_fail += f

        p, f = print_results(
            "Suite 1B: NAS Golden Vectors (DLT_USER0=147 -> nas-eps)",
            verify_nas_vectors(tshark_bin, nas_data["vectors"], verbose_all=args.verbose),
            show_verbose=args.verbose,
        )
        total_pass += p
        total_fail += f

        p, f = print_results(
            "Suite 1C: GTP-U Golden Vectors (Eth+IPv4+UDP[:2152]+GTP-U)",
            verify_gtpu_vectors(tshark_bin, gtpu_data["vectors"], verbose_all=args.verbose),
            show_verbose=args.verbose,
        )
        total_pass += p
        total_fail += f

    for manifest_path in args.vectors_json:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("s1ap"):
            p, f = print_results(
                f"Suite 2 (Manifest S1AP): {manifest_path.name}",
                verify_s1ap_vectors(tshark_bin, manifest["s1ap"], verbose_all=args.verbose),
                show_verbose=args.verbose,
            )
            total_pass += p
            total_fail += f
        if manifest.get("nas"):
            p, f = print_results(
                f"Suite 2 (Manifest NAS): {manifest_path.name}",
                verify_nas_vectors(tshark_bin, manifest["nas"], verbose_all=args.verbose),
                show_verbose=args.verbose,
            )
            total_pass += p
            total_fail += f
        if manifest.get("gtpu"):
            p, f = print_results(
                f"Suite 2 (Manifest GTP-U): {manifest_path.name}",
                verify_gtpu_vectors(tshark_bin, manifest["gtpu"], verbose_all=args.verbose),
                show_verbose=args.verbose,
            )
            total_pass += p
            total_fail += f
        if manifest.get("sctp"):
            p, f = print_results(
                f"Suite 2 (Manifest SCTP): {manifest_path.name}",
                verify_sctp_vectors(tshark_bin, manifest["sctp"], verbose_all=args.verbose),
                show_verbose=args.verbose,
            )
            total_pass += p
            total_fail += f

    for pcap_path in args.pcap:
        p, f = print_results(
            f"Suite 2 (PCAPNG): {pcap_path.name}",
            verify_pcapng_file(tshark_bin, pcap_path, verbose_all=args.verbose),
            show_verbose=args.verbose,
        )
        total_pass += p
        total_fail += f

    if args.check_mcp:
        p, f = print_results(
            "MCP Tool Check: kb_mcp_server.decode_hex_with_tshark",
            verify_mcp_decode_hex_with_tshark(args.kb_vectors),
            show_verbose=args.verbose,
        )
        total_pass += p
        total_fail += f

    print(f"\nTOTAL: {total_pass} passed, {total_fail} failed")
    return 0 if total_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

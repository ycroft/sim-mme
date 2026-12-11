#!/usr/bin/env python3
"""Local 3GPP Knowledge Base MCP Server (JSON-RPC 2.0 over stdio).

Pure Python 3.13 standard library. Zero external dependencies.
Supports both newline-delimited JSON-RPC and Content-Length framed JSON-RPC.

Tools exposed:
  - search_3gpp_spec
  - lookup_s1ap_procedure
  - lookup_s1ap_ie
  - lookup_nas_msg
  - get_golden_vector
  - decode_hex_with_tshark
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from build_index import (  # noqa: E402
    DEFAULT_KB_DIR,
    build_index,
    iter_vector_lists,
    search_index,
)

SERVER_NAME = "mme-simulator-3gpp-kb"
SERVER_VERSION = "0.1.0"
MCP_PROTOCOL_VERSION = "2024-11-05"

TSHARK_DISSECTOR_MAP = {
    "s1ap": "s1ap",
    "nas-eps": "nas-eps",
    "nas_eps": "nas-eps",
    "nas": "nas-eps",
    "gtp": "gtp",
    "gtpu": "gtp",
    "gtp-u": "gtp",
    "sctp": "sctp",
}


def discover_tshark() -> str | None:
    """Locate tshark executable on PATH or standard Windows install locations."""
    found = shutil.which("tshark")
    if found:
        return found
    candidates = [
        Path(r"C:\Program Files\Wireshark\tshark.exe"),
        Path(r"C:\Program Files (x86)\Wireshark\tshark.exe"),
    ]
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return None


def _write_dlt_user0_pcap(path: Path, payload: bytes) -> None:
    """Write a minimal libpcap file with DLT_USER0 (linktype 147) and 1 packet."""
    # Global header: magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen=65535, network=147
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 147)
    pkt_hdr = struct.pack("<IIII", 0, 0, len(payload), len(payload))
    path.write_bytes(global_hdr + pkt_hdr + payload)


class KnowledgeBaseService:
    """Core query engine backed by kb/dictionaries, kb/vectors, and kb/index/kb.db."""

    def __init__(self, kb_dir: Path = DEFAULT_KB_DIR, db_path: Path | None = None):
        self.kb_dir = kb_dir
        self.db_path = db_path or (kb_dir / "index" / "kb.db")
        self._dict_cache: dict[str, dict[str, Any]] = {}

    def _load_dict(self, filename: str) -> dict[str, Any]:
        if filename not in self._dict_cache:
            path = self.kb_dir / "dictionaries" / filename
            if not path.is_file():
                raise FileNotFoundError(f"Dictionary not found: {path}")
            self._dict_cache[filename] = json.loads(path.read_text(encoding="utf-8"))
        return self._dict_cache[filename]

    def _ensure_index(self) -> Path:
        if not self.db_path.is_file():
            build_index(self.kb_dir, self.db_path)
        return self.db_path

    def search_3gpp_spec(
        self,
        query: str,
        spec: str | None = None,
        kind: str | None = None,
        top_k: int = 10,
    ) -> dict[str, Any]:
        db = self._ensure_index()
        hits = search_index(db, query, spec=spec, kind=kind, top_k=top_k)
        return {
            "query": query,
            "spec_filter": spec,
            "kind_filter": kind,
            "count": len(hits),
            "results": hits,
        }

    def lookup_s1ap_procedure(
        self,
        proc_id: int | None = None,
        name: str | None = None,
    ) -> dict[str, Any]:
        data = self._load_dict("s1ap_procedures.json")
        procs: list[dict[str, Any]] = data.get("procedures", [])

        if proc_id is not None:
            pid = int(proc_id)
            matches = [p for p in procs if p["id"] == pid]
            return {"spec": data.get("spec"), "matches": matches, "count": len(matches)}

        if name:
            needle = name.strip().lower()
            exact = [
                p
                for p in procs
                if p["name"].lower() == needle
                or p["constant"].lower() == needle
                or str(p.get("initiating_message", "")).lower() == needle
            ]
            if exact:
                return {"spec": data.get("spec"), "matches": exact, "count": len(exact)}
            partial = [
                p
                for p in procs
                if needle in p["name"].lower()
                or needle in p["constant"].lower()
                or needle in str(p.get("initiating_message", "")).lower()
                or needle in str(p.get("successful_outcome", "")).lower()
            ]
            return {"spec": data.get("spec"), "matches": partial, "count": len(partial)}

        return {
            "spec": data.get("spec"),
            "count": len(procs),
            "matches": [{"id": p["id"], "name": p["name"], "section": p["section"]} for p in procs],
        }

    def lookup_s1ap_ie(
        self,
        ie_id: int | None = None,
        name: str | None = None,
    ) -> dict[str, Any]:
        data = self._load_dict("s1ap_ie_ids.json")
        ies: list[dict[str, Any]] = data.get("ies", [])

        if ie_id is not None:
            iid = int(ie_id)
            matches = [ie for ie in ies if ie["id"] == iid]
            return {"spec": data.get("spec"), "matches": matches, "count": len(matches)}

        if name:
            needle = name.strip().lower()
            exact = [
                ie
                for ie in ies
                if ie["name"].lower() == needle
                or ie["constant"].lower() == needle
                or ie["asn1_type"].lower() == needle
            ]
            if exact:
                return {"spec": data.get("spec"), "matches": exact, "count": len(exact)}
            partial = [
                ie
                for ie in ies
                if needle in ie["name"].lower()
                or needle in ie["constant"].lower()
                or needle in ie["asn1_type"].lower()
                or needle in str(ie.get("category", "")).lower()
            ]
            return {"spec": data.get("spec"), "matches": partial, "count": len(partial)}

        return {
            "spec": data.get("spec"),
            "count": len(ies),
            "matches": [{"id": ie["id"], "name": ie["name"], "category": ie.get("category")} for ie in ies],
        }

    def lookup_nas_msg(
        self,
        msg_type: str | int | None = None,
        name: str | None = None,
    ) -> dict[str, Any]:
        data = self._load_dict("nas_emm_esm.json")
        all_msgs: list[dict[str, Any]] = []
        for m in data.get("emm_messages", []):
            all_msgs.append({"protocol": "EMM", **m})
        for m in data.get("esm_messages", []):
            all_msgs.append({"protocol": "ESM", **m})

        if msg_type is not None:
            if isinstance(msg_type, int):
                target_int = msg_type
            else:
                raw = str(msg_type).strip().lower()
                target_int = int(raw, 16) if raw.startswith("0x") else (
                    int(raw, 16) if re.fullmatch(r"[0-9a-f]{2}", raw) and any(c in "abcdef" for c in raw)
                    else int(raw, 0)
                )
            matches = [m for m in all_msgs if m["int"] == target_int]
            return {"spec": data.get("spec"), "matches": matches, "count": len(matches)}

        if name:
            needle = name.strip().lower()
            matches = [m for m in all_msgs if needle in m["name"].lower()]
            if not matches:
                # Fallback search in key_ies and causes for convenience
                ie_hits = [
                    {"kind": "ie", **ie}
                    for ie in data.get("key_ies", [])
                    if needle in ie["name"].lower() or needle == ie["iei"].lower()
                ]
                return {"spec": data.get("spec"), "matches": ie_hits, "count": len(ie_hits)}
            return {"spec": data.get("spec"), "matches": matches, "count": len(matches)}

        return {
            "spec": data.get("spec"),
            "emm_count": len(data.get("emm_messages", [])),
            "esm_count": len(data.get("esm_messages", [])),
            "matches": all_msgs,
        }

    def get_golden_vector(
        self,
        layer: str | None = None,
        name: str | None = None,
    ) -> dict[str, Any]:
        vectors_root = self.kb_dir / "vectors"
        if not vectors_root.is_dir():
            return {
                "available": False,
                "count": 0,
                "vectors": [],
                "message": f"Vectors directory does not exist yet: {vectors_root}",
            }

        search_dir = vectors_root / layer if layer else vectors_root
        if not search_dir.is_dir():
            available_layers = sorted(
                p.name for p in vectors_root.iterdir() if p.is_dir()
            )
            return {
                "available": True,
                "count": 0,
                "vectors": [],
                "available_layers": available_layers,
                "message": f"Layer '{layer}' not found under kb/vectors/",
            }

        json_files = sorted(search_dir.rglob("*.json"))
        needle = name.strip().lower() if name else None
        matched: list[dict[str, Any]] = []

        for jf in json_files:
            rel = jf.relative_to(vectors_root).as_posix()
            try:
                content = json.loads(jf.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                continue

            groups = iter_vector_lists(content)
            if needle is None:
                entry_info: dict[str, Any] = {
                    "file": rel,
                    "layer": jf.parent.name if jf.parent != vectors_root else "root",
                    "name": jf.stem,
                }
                if groups:
                    all_names: list[str] = []
                    for group_key, vec_list in groups:
                        for i, v in enumerate(vec_list):
                            if isinstance(v, dict):
                                all_names.append(str(v.get("name", v.get("id", f"{group_key}#{i}"))))
                    entry_info["vector_count"] = sum(len(vlist) for _, vlist in groups)
                    entry_info["vector_groups"] = [gk for gk, _ in groups]
                    entry_info["vector_names"] = all_names
                matched.append(entry_info)
            else:
                sub: list[dict[str, Any]] = []
                for group_key, vec_list in groups:
                    group_matches = needle in group_key.lower()
                    for v in vec_list:
                        if not isinstance(v, dict):
                            continue
                        if (
                            group_matches
                            or needle in str(v.get("name", "")).lower()
                            or needle in str(v.get("id", "")).lower()
                        ):
                            sub.append({"group": group_key, **v})
                if sub:
                    matched.append({"file": rel, "matches": sub})
                elif needle in jf.stem.lower() or needle in rel.lower():
                    matched.append({"file": rel, "data": content})

        return {
            "available": True,
            "layer": layer,
            "name_filter": name,
            "count": len(matched),
            "vectors": matched,
        }

    def decode_hex_with_tshark(
        self,
        protocol: str,
        hex_data: str,
    ) -> dict[str, Any]:
        proto_key = protocol.strip().lower()
        dissector = TSHARK_DISSECTOR_MAP.get(proto_key)
        if not dissector:
            return {
                "available": discover_tshark() is not None,
                "error": f"Unsupported protocol '{protocol}'. Supported: {sorted(TSHARK_DISSECTOR_MAP.keys())}",
            }

        cleaned = re.sub(r"[\s:,-]+", "", hex_data.strip())
        if cleaned.lower().startswith("0x"):
            cleaned = cleaned[2:]
        if not cleaned or len(cleaned) % 2 != 0 or not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
            return {
                "available": discover_tshark() is not None,
                "error": "Invalid hex_data: must be a non-empty even-length hexadecimal string.",
            }
        payload = bytes.fromhex(cleaned)

        tshark_bin = discover_tshark()
        if not tshark_bin:
            return {
                "available": False,
                "protocol": dissector,
                "byte_len": len(payload),
                "normalized_hex": cleaned.lower(),
                "message": (
                    "tshark executable was not found on PATH or at "
                    r"'C:\Program Files\Wireshark\tshark.exe'. "
                    "Install Wireshark to enable live packet dissection."
                ),
            }

        with tempfile.TemporaryDirectory(prefix="kb_tshark_") as tmpdir:
            pcap_path = Path(tmpdir) / "input.pcap"
            _write_dlt_user0_pcap(pcap_path, payload)
            uat_arg = f'uat:user_dlts:"User 0 (DLT=147)","{dissector}","0","","0",""'
            cmd = [tshark_bin, "-r", str(pcap_path), "-o", uat_arg, "-T", "json"]
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                return {
                    "available": True,
                    "tshark": tshark_bin,
                    "protocol": dissector,
                    "error": f"tshark execution failed: {exc}",
                }

            if proc.returncode != 0:
                return {
                    "available": True,
                    "tshark": tshark_bin,
                    "protocol": dissector,
                    "returncode": proc.returncode,
                    "stderr": proc.stderr.strip(),
                }

            try:
                decoded = json.loads(proc.stdout) if proc.stdout.strip() else []
            except json.JSONDecodeError:
                decoded = proc.stdout

            return {
                "available": True,
                "tshark": tshark_bin,
                "protocol": dissector,
                "byte_len": len(payload),
                "decoded": decoded,
            }


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "search_3gpp_spec",
        "description": (
            "Full-text BM25 search across local 3GPP Markdown specs, ASN.1 modules, "
            "protocol dictionaries, and golden vectors via SQLite FTS5."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search keywords or protocol identifiers"},
                "spec": {"type": "string", "description": "Optional spec filter (e.g. '36.413', '24.301')"},
                "kind": {
                    "type": "string",
                    "enum": ["spec", "dictionary", "asn1", "vector"],
                    "description": "Optional document kind filter",
                },
                "top_k": {"type": "integer", "default": 10, "minimum": 1, "maximum": 50},
            },
            "required": ["query"],
        },
    },
    {
        "name": "lookup_s1ap_procedure",
        "description": "Lookup 3GPP TS 36.413 S1AP ProcedureCode, class, criticality, messages, and clause.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer", "description": "S1AP ProcedureCode integer (0..255)"},
                "name": {"type": "string", "description": "Procedure or message name / constant"},
            },
        },
    },
    {
        "name": "lookup_s1ap_ie",
        "description": "Lookup 3GPP TS 36.413 S1AP ProtocolIE-ID, constant name, ASN.1 type, and section.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer", "description": "S1AP ProtocolIE-ID integer (0..65535)"},
                "name": {"type": "string", "description": "IE name, ASN.1 constant, or category (e.g. 'endc')"},
            },
        },
    },
    {
        "name": "lookup_nas_msg",
        "description": "Lookup 3GPP TS 24.301 EMM/ESM NAS message types (or IEs) by hex code or name.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "msg_type": {"type": ["string", "integer"], "description": "Message type hex (e.g. '0x41') or int"},
                "name": {"type": "string", "description": "NAS message or IE name substring"},
            },
        },
    },
    {
        "name": "get_golden_vector",
        "description": "List or retrieve golden hex / cryptographic test vectors stored under kb/vectors/.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "layer": {"type": "string", "description": "Vector layer directory (crypto, s1ap, nas, gtpu)"},
                "name": {"type": "string", "description": "Optional vector file or entry name filter"},
            },
        },
    },
    {
        "name": "decode_hex_with_tshark",
        "description": "Dissect raw S1AP / NAS-EPS / GTP-U hexadecimal payload with local tshark if installed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "protocol": {
                    "type": "string",
                    "description": "Protocol dissector: s1ap, nas-eps, gtp, sctp",
                },
                "hex_data": {"type": "string", "description": "Hexadecimal payload bytes"},
            },
            "required": ["protocol", "hex_data"],
        },
    },
]


class McpJsonRpcServer:
    """JSON-RPC 2.0 protocol dispatcher for the 3GPP Knowledge Base MCP Server."""

    def __init__(self, service: KnowledgeBaseService):
        self.service = service
        self.initialized = False

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        msg_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        # Notifications have no 'id' and must not elicit a response.
        if method == "notifications/initialized":
            self.initialized = True
            return None
        if msg_id is None and isinstance(method, str) and method.startswith("notifications/"):
            return None

        try:
            if method == "initialize":
                result: Any = {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOL_DEFINITIONS}
            elif method == "tools/call":
                tool_name = params.get("name")
                arguments = params.get("arguments") or {}
                payload, is_error = self._call_tool(str(tool_name), arguments)
                result = {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, indent=2, ensure_ascii=False),
                        }
                    ],
                    "isError": is_error,
                }
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }

            return {"jsonrpc": "2.0", "id": msg_id, "result": result}
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32603, "message": f"Internal error: {exc}"},
            }

    def _call_tool(self, name: str, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        if name == "search_3gpp_spec":
            return (
                self.service.search_3gpp_spec(
                    query=str(args.get("query", "")),
                    spec=args.get("spec"),
                    kind=args.get("kind"),
                    top_k=int(args.get("top_k", 10)),
                ),
                False,
            )
        if name == "lookup_s1ap_procedure":
            return (
                self.service.lookup_s1ap_procedure(
                    proc_id=args.get("id"),
                    name=args.get("name"),
                ),
                False,
            )
        if name == "lookup_s1ap_ie":
            return (
                self.service.lookup_s1ap_ie(
                    ie_id=args.get("id"),
                    name=args.get("name"),
                ),
                False,
            )
        if name == "lookup_nas_msg":
            return (
                self.service.lookup_nas_msg(
                    msg_type=args.get("msg_type"),
                    name=args.get("name"),
                ),
                False,
            )
        if name == "get_golden_vector":
            return (
                self.service.get_golden_vector(
                    layer=args.get("layer"),
                    name=args.get("name"),
                ),
                False,
            )
        if name == "decode_hex_with_tshark":
            res = self.service.decode_hex_with_tshark(
                protocol=str(args.get("protocol", "")),
                hex_data=str(args.get("hex_data", "")),
            )
            return res, "error" in res

        return {"error": f"Unknown tool: {name}"}, True

    def serve_stdio(self) -> int:
        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer

        while True:
            line = stdin.readline()
            if not line:
                break

            stripped = line.strip()
            if not stripped:
                continue

            # Detect Content-Length header framing vs newline-delimited JSON
            if stripped.lower().startswith(b"content-length:"):
                framed = True
                content_length = int(stripped.split(b":", 1)[1].strip())
                # Consume remaining headers until blank line
                while True:
                    hdr = stdin.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                body = stdin.read(content_length)
            else:
                framed = False
                body = stripped

            try:
                req = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                self._write_response(stdout, err_resp, framed=framed)
                continue

            resp = self.handle_message(req)
            if resp is not None:
                self._write_response(stdout, resp, framed=framed)

        return 0

    @staticmethod
    def _write_response(stdout: Any, payload: dict[str, Any], *, framed: bool) -> None:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if framed:
            header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
            stdout.write(header + encoded)
        else:
            stdout.write(encoded + b"\n")
        stdout.flush()


def run_self_test(kb_dir: Path = DEFAULT_KB_DIR, db_path: Path | None = None) -> int:
    """Exercise full JSON-RPC MCP lifecycle and all 6 tools."""
    service = KnowledgeBaseService(kb_dir=kb_dir, db_path=db_path)
    server = McpJsonRpcServer(service)

    # 1. initialize
    r_init = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "self-test", "version": "1.0"},
            },
        }
    )
    assert r_init and r_init["result"]["serverInfo"]["name"] == SERVER_NAME

    # 2. notifications/initialized (must return None)
    r_notif = server.handle_message(
        {"jsonrpc": "2.0", "method": "notifications/initialized"}
    )
    assert r_notif is None and server.initialized is True

    # 3. tools/list
    r_list = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert r_list is not None
    tool_names = [t["name"] for t in r_list["result"]["tools"]]
    expected = [
        "search_3gpp_spec",
        "lookup_s1ap_procedure",
        "lookup_s1ap_ie",
        "lookup_nas_msg",
        "get_golden_vector",
        "decode_hex_with_tshark",
    ]
    assert tool_names == expected, f"Unexpected tools: {tool_names}"

    def call_and_parse(call_id: int, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": call_id,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            }
        )
        assert resp is not None and "result" in resp, f"Tool {tool} failed: {resp}"
        assert resp["result"]["isError"] is False, f"Tool {tool} error: {resp}"
        return json.loads(resp["result"]["content"][0]["text"])

    # 4. lookup_s1ap_procedure
    p_res = call_and_parse(3, "lookup_s1ap_procedure", {"id": 50})
    assert p_res["matches"][0]["name"] == "E-RABModificationIndication"

    # 5. lookup_s1ap_ie
    ie_res = call_and_parse(4, "lookup_s1ap_ie", {"id": 269})
    assert ie_res["matches"][0]["name"] == "NRUESecurityCapabilities"

    # 6. lookup_nas_msg
    nas_res = call_and_parse(5, "lookup_nas_msg", {"msg_type": "0x41"})
    assert nas_res["matches"][0]["name"] == "Attach request"

    # 7. search_3gpp_spec
    s_res = call_and_parse(6, "search_3gpp_spec", {"query": "SecondaryRATDataUsageReport", "top_k": 5})
    assert s_res["count"] >= 1, f"Expected FTS5 search hit, got: {s_res}"

    # 8. get_golden_vector (works even if kb/vectors/ is empty or populated)
    v_res = call_and_parse(7, "get_golden_vector", {})
    assert "vectors" in v_res

    # 9. decode_hex_with_tshark (gracefully reports availability or decodes)
    t_res = call_and_parse(8, "decode_hex_with_tshark", {"protocol": "nas-eps", "hex_data": "0741"})
    assert "available" in t_res

    print(
        f"SELF-TEST PASS: {SERVER_NAME} v{SERVER_VERSION} | "
        f"{len(tool_names)} tools verified | "
        f"FTS5 hits={s_res['count']} | tshark_available={t_res['available']}"
    )
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Local 3GPP Knowledge Base MCP Server")
    parser.add_argument(
        "--kb-dir",
        type=Path,
        default=DEFAULT_KB_DIR,
        help="Path to kb/ directory (default: <repo>/kb)",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="Path to SQLite FTS5 db (default: <kb-dir>/index/kb.db)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run automated JSON-RPC self-test across all MCP tools and exit",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.self_test:
        return run_self_test(kb_dir=args.kb_dir, db_path=args.db)
    service = KnowledgeBaseService(kb_dir=args.kb_dir, db_path=args.db)
    server = McpJsonRpcServer(service)
    return server.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())

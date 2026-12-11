#!/usr/bin/env python3
"""Comprehensive unittest suite for the Local 3GPP Knowledge Base (`kb/`)."""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
KB_DIR = TOOLS_DIR.parent
REPO_ROOT = KB_DIR.parent

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import build_index  # noqa: E402
import extract_asn1  # noqa: E402
import fetch_specs  # noqa: E402
import kb_mcp_server  # noqa: E402
import parse_docx_to_md  # noqa: E402


def make_synthetic_docx_bytes(document_xml_body: str) -> bytes:
    """Create a valid minimal .docx ZIP payload in memory."""
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{document_xml_body}</w:body>"
        "</w:document>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", doc_xml.encode("utf-8"))
    return buf.getvalue()


class TestDictionariesIntegrity(unittest.TestCase):
    def test_s1ap_procedures_integrity(self) -> None:
        data = json.loads(
            (KB_DIR / "dictionaries" / "s1ap_procedures.json").read_text(encoding="utf-8")
        )
        procs = data["procedures"]
        self.assertGreaterEqual(len(procs), 60)

        seen_ids: set[int] = set()
        seen_consts: set[str] = set()
        by_id: dict[int, dict] = {}
        for p in procs:
            self.assertNotIn(p["id"], seen_ids, f"Duplicate procedure ID {p['id']}")
            self.assertNotIn(p["constant"], seen_consts, f"Duplicate constant {p['constant']}")
            self.assertIn(p["class"], (1, 2))
            self.assertIn(p["criticality"], ("reject", "ignore", "notify"))
            seen_ids.add(p["id"])
            seen_consts.add(p["constant"])
            by_id[p["id"]] = p

        # Spot-check critical verified 3GPP TS 36.413 R15/R16 assignments
        self.assertEqual(by_id[0]["name"], "HandoverPreparation")
        self.assertEqual(by_id[9]["name"], "InitialContextSetup")
        self.assertEqual(by_id[12]["name"], "InitialUEMessage")
        self.assertEqual(by_id[17]["name"], "S1Setup")
        self.assertEqual(by_id[35]["name"], "OverloadStop")
        self.assertEqual(by_id[35]["criticality"], "reject")
        self.assertEqual(by_id[50]["name"], "E-RABModificationIndication")
        self.assertEqual(by_id[57]["name"], "NASDeliveryIndication")
        self.assertEqual(by_id[62]["name"], "SecondaryRATDataUsageReport")

    def test_s1ap_ie_ids_integrity(self) -> None:
        data = json.loads(
            (KB_DIR / "dictionaries" / "s1ap_ie_ids.json").read_text(encoding="utf-8")
        )
        ies = data["ies"]
        self.assertGreaterEqual(len(ies), 65)

        seen_ids: set[int] = set()
        seen_consts: set[str] = set()
        by_id: dict[int, dict] = {}
        ids_in_order: list[int] = []
        for ie in ies:
            self.assertNotIn(ie["id"], seen_ids, f"Duplicate IE ID {ie['id']}")
            self.assertNotIn(ie["constant"], seen_consts, f"Duplicate IE constant {ie['constant']}")
            self.assertTrue(0 <= ie["id"] <= 65535)
            seen_ids.add(ie["id"])
            seen_consts.add(ie["constant"])
            ids_in_order.append(ie["id"])
            by_id[ie["id"]] = ie
        self.assertEqual(ids_in_order, sorted(ids_in_order), "IE IDs should be in ascending numerical order")

        # Verify authoritative TS 36.413 Section 9.3.6 ProtocolIE-IDs
        expected_ids = {
            0: "id-MME-UE-S1AP-ID",
            8: "id-eNB-UE-S1AP-ID",
            16: "id-E-RABToBeSetupListBearerSUReq",
            17: "id-E-RABToBeSetupItemBearerSUReq",
            24: "id-E-RABToBeSetupListCtxtSUReq",
            26: "id-NAS-PDU",
            28: "id-E-RABSetupListBearerSURes",
            40: "id-SecurityContext",
            41: "id-HandoverRestrictionList",
            43: "id-UEPagingID",
            46: "id-TAIList",
            50: "id-E-RABSetupItemCtxtSURes",
            51: "id-E-RABSetupListCtxtSURes",
            52: "id-E-RABToBeSetupItemCtxtSUReq",
            59: "id-Global-ENB-ID",
            64: "id-SupportedTAs",
            66: "id-uEaggregateMaximumBitrate",
            67: "id-TAI",
            73: "id-SecurityKey",
            80: "id-UEIdentityIndexValue",
            87: "id-RelativeMMECapacity",
            92: "id-ResetType",
            96: "id-S-TMSI",
            99: "id-UE-S1AP-IDs",
            100: "id-EUTRAN-CGI",
            105: "id-ServedGUMMEIs",
            107: "id-UESecurityCapabilities",
            134: "id-RRC-Establishment-Cause",
            199: "id-E-RABToBeModifiedListBearerModInd",
            200: "id-E-RABToBeModifiedItemBearerModInd",
            203: "id-E-RABModifyListBearerModConf",
            204: "id-E-RABModifyItemBearerModConf",
            259: "id-extended-uEaggregateMaximumBitRateDL",
            260: "id-extended-uEaggregateMaximumBitRateUL",
            264: "id-SecondaryRATDataUsageReportList",
            269: "id-NRUESecurityCapabilities",
        }
        for ie_id, const_name in expected_ids.items():
            self.assertIn(ie_id, by_id)
            self.assertEqual(by_id[ie_id]["constant"], const_name)

    def test_s1ap_causes_integrity(self) -> None:
        data = json.loads(
            (KB_DIR / "dictionaries" / "s1ap_causes.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(data["choice_tags"]), 5)
        for group in (
            "CauseRadioNetwork",
            "CauseTransport",
            "CauseNas",
            "CauseProtocol",
            "CauseMisc",
        ):
            grp = data[group]
            roots = grp["root"]
            exts = grp["extensions"]
            self.assertEqual([r["index"] for r in roots], list(range(len(roots))))
            self.assertEqual([e["ext_index"] for e in exts], list(range(len(exts))))
            all_names = [r["name"] for r in roots] + [e["name"] for e in exts]
            self.assertEqual(len(all_names), len(set(all_names)), f"Duplicate name in {group}")

    def test_nas_emm_esm_integrity(self) -> None:
        data = json.loads(
            (KB_DIR / "dictionaries" / "nas_emm_esm.json").read_text(encoding="utf-8")
        )
        hex_re = re.compile(r"^0x[0-9a-f]{2}$")

        for list_key in ("emm_messages", "esm_messages"):
            seen_int: set[int] = set()
            for m in data[list_key]:
                self.assertRegex(m["hex"], hex_re)
                self.assertEqual(int(m["hex"], 16), m["int"])
                self.assertNotIn(m["int"], seen_int)
                seen_int.add(m["int"])

        for cause_key in ("emm_causes", "esm_causes"):
            seen_codes: set[int] = set()
            for c in data[cause_key]:
                self.assertRegex(c["hex"], hex_re)
                self.assertEqual(int(c["hex"], 16), c["code"])
                self.assertNotIn(c["code"], seen_codes)
                seen_codes.add(c["code"])

        for ie in data["key_ies"]:
            self.assertRegex(ie["iei"], hex_re)
            self.assertIn(ie["protocol"], ("EMM", "ESM"))

        emm_by_hex = {m["hex"]: m["name"] for m in data["emm_messages"]}
        esm_by_hex = {m["hex"]: m["name"] for m in data["esm_messages"]}
        self.assertEqual(emm_by_hex["0x41"], "Attach request")
        self.assertEqual(emm_by_hex["0x60"], "EMM status")
        self.assertEqual(emm_by_hex["0x68"], "Downlink generic NAS transport")
        self.assertEqual(esm_by_hex["0xc1"], "Activate default EPS bearer context request")
        self.assertEqual(esm_by_hex["0xd0"], "PDN connectivity request")
        self.assertEqual(esm_by_hex["0xe8"], "ESM status")

        ies_by_name = {ie["name"]: ie for ie in data["key_ies"]}
        self.assertIn("octet 9, bit 5 (mask 0x10)", ies_by_name["UE network capability"]["context"])
        self.assertEqual(ies_by_name["IMEISV"]["section"], "9.9.3.20")

    def test_qci_profiles_integrity(self) -> None:
        data = json.loads(
            (KB_DIR / "dictionaries" / "qci_profiles.json").read_text(encoding="utf-8")
        )
        profiles = data["profiles"]
        qcis = [p["qci"] for p in profiles]
        self.assertEqual(len(qcis), len(set(qcis)), "Duplicate QCI values")
        for expected in (1, 2, 3, 4, 5, 6, 7, 8, 9, 65, 66, 67, 69, 70, 75, 79, 80, 82, 83, 84, 85, 86):
            self.assertIn(expected, qcis)
        for p in profiles:
            self.assertIn(p["resource_type"], ("GBR", "Non-GBR", "Delay-critical GBR"))
            self.assertTrue(0 <= p["dscp_value"] <= 63)


class TestManifestAndFetchSpecs(unittest.TestCase):
    def test_manifest_stdlib_parser(self) -> None:
        text = (KB_DIR / "manifest.yaml").read_text(encoding="utf-8")
        parsed = fetch_specs.parse_manifest_yaml_stdlib(text)
        self.assertEqual(parsed["schema_version"], 1)
        specs = parsed["specs"]
        self.assertGreaterEqual(len(specs), 20)
        ids = {s["id"] for s in specs}
        for req_id in ("ts-36.413", "ts-24.301", "ts-29.281", "ts-33.401", "ts-37.340", "rfc-4960", "rfc-9260"):
            self.assertIn(req_id, ids)

    def test_fetch_specs_cli_list_and_dry_run(self) -> None:
        p_list = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "fetch_specs.py"), "--list", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        specs = json.loads(p_list.stdout)
        self.assertGreaterEqual(len(specs), 20)

        p_dry = subprocess.run(
            [
                sys.executable,
                str(TOOLS_DIR / "fetch_specs.py"),
                "--dry-run",
                "--spec",
                "ts-36.413",
                "--json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        plan = json.loads(p_dry.stdout)
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0]["id"], "ts-36.413")
        self.assertEqual(plan[0]["status"], "dry-run")


class TestDocxToMarkdown(unittest.TestCase):
    def test_synthetic_docx_conversion_with_merged_table(self) -> None:
        body_xml = """
        <w:p>
          <w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
          <w:r><w:t>8.2.5 E-RAB Modification Indication</w:t></w:r>
        </w:p>
        <w:p>
          <w:r><w:t>Used in EN\u2013DC Option 3x to switch S1-U DL TEID.</w:t></w:r>
        </w:p>
        <w:tbl>
          <w:tr>
            <w:tc><w:p><w:r><w:t>IE/Group Name</w:t></w:r></w:p></w:tc>
            <w:tc><w:p><w:r><w:t>Presence</w:t></w:r></w:p></w:tc>
            <w:tc><w:p><w:r><w:t>Criticality</w:t></w:r></w:p></w:tc>
          </w:tr>
          <w:tr>
            <w:tc>
              <w:tcPr><w:vMerge w:val="restart"/></w:tcPr>
              <w:p><w:r><w:t>MME-UE-S1AP-ID</w:t></w:r></w:p>
            </w:tc>
            <w:tc>
              <w:tcPr><w:gridSpan w:val="2"/></w:tcPr>
              <w:p><w:r><w:t>M / reject</w:t></w:r></w:p>
            </w:tc>
          </w:tr>
          <w:tr>
            <w:tc>
              <w:tcPr><w:vMerge/></w:tcPr>
              <w:p><w:r><w:t></w:t></w:r></w:p>
            </w:tc>
            <w:tc><w:p><w:r><w:t>M</w:t></w:r></w:p></w:tc>
            <w:tc><w:p><w:r><w:t>reject</w:t></w:r></w:p></w:tc>
          </w:tr>
        </w:tbl>
        """
        docx_bytes = make_synthetic_docx_bytes(body_xml)
        md = parse_docx_to_md.parse_docx_bytes_to_markdown(docx_bytes)

        self.assertIn("# 8.2.5 E-RAB Modification Indication", md)
        self.assertIn("EN-DC Option 3x", md)
        self.assertIn("| IE/Group Name | Presence | Criticality |", md)
        self.assertIn("| MME-UE-S1AP-ID | M / reject |  |", md)
        self.assertIn("| MME-UE-S1AP-ID | M | reject |", md)

        # Also test CLI end-to-end with temp .docx
        with tempfile.TemporaryDirectory() as tmp:
            docx_file = Path(tmp) / "sample.docx"
            out_md = Path(tmp) / "sample.md"
            docx_file.write_bytes(docx_bytes)
            rc = parse_docx_to_md.main([str(docx_file), "--out", str(out_md)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_md.is_file())
            self.assertIn("# 8.2.5 E-RAB Modification Indication", out_md.read_text(encoding="utf-8"))


class TestAsn1Extractor(unittest.TestCase):
    def test_extract_and_validate_subset_file(self) -> None:
        subset_path = KB_DIR / "asn1" / "S1AP-Constants-Subset.asn"
        modules = extract_asn1.extract_asn1_modules(subset_path.read_text(encoding="utf-8"))
        self.assertEqual(len(modules), 3)
        self.assertEqual(
            [m.name for m in modules],
            ["S1AP-CommonDataTypes", "S1AP-Constants", "S1AP-PDU-Descriptions-Subset"],
        )
        for mod in modules:
            self.assertEqual(mod.errors, [], f"Unexpected ASN.1 errors in {mod.name}: {mod.errors}")

    def test_extract_from_synthetic_docx(self) -> None:
        body_xml = """
        <w:p><w:r><w:t>9.3.6 Constant Definitions</w:t></w:r></w:p>
        <w:p><w:r><w:t>Demo-Constants { 0 4 0 0 21 }</w:t></w:r></w:p>
        <w:p><w:r><w:t>DEFINITIONS AUTOMATIC TAGS ::=</w:t></w:r></w:p>
        <w:p><w:r><w:t>BEGIN</w:t></w:r></w:p>
        <w:p><w:r><w:t>id-S1Setup INTEGER ::= 17</w:t></w:r></w:p>
        <w:p><w:r><w:t>END</w:t></w:r></w:p>
        """
        text = extract_asn1.read_text_from_docx_bytes(make_synthetic_docx_bytes(body_xml))
        modules = extract_asn1.extract_asn1_modules(text)
        self.assertEqual(len(modules), 1)
        self.assertEqual(modules[0].name, "Demo-Constants")
        self.assertEqual(modules[0].errors, [])

    def test_detects_unbalanced_module(self) -> None:
        bad_asn = """
        Broken-Module DEFINITIONS AUTOMATIC TAGS ::=
        BEGIN
        BadType ::= SEQUENCE { a INTEGER
        END
        """
        modules = extract_asn1.extract_asn1_modules(bad_asn)
        self.assertEqual(len(modules), 1)
        self.assertTrue(len(modules[0].errors) >= 1)


class TestFts5IndexAndMcpServer(unittest.TestCase):
    def test_isolated_index_build_and_search(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_kb = Path(tmp) / "kb"
            (tmp_kb / "specs").mkdir(parents=True)
            (tmp_kb / "dictionaries").mkdir(parents=True)
            (tmp_kb / "asn1").mkdir(parents=True)
            (tmp_kb / "vectors" / "crypto").mkdir(parents=True)

            (tmp_kb / "specs" / "ts-36.413-notes.md").write_text(
                "# 8.2.5 E-RAB Modification Indication\nUsed in EN-DC Option 3x.\n",
                encoding="utf-8",
            )
            (tmp_kb / "dictionaries" / "s1ap_procedures.json").write_text(
                (KB_DIR / "dictionaries" / "s1ap_procedures.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (tmp_kb / "asn1" / "S1AP-Constants-Subset.asn").write_text(
                (KB_DIR / "asn1" / "S1AP-Constants-Subset.asn").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (tmp_kb / "vectors" / "crypto" / "milenage_sample.json").write_text(
                json.dumps({"spec": "TS 35.207", "vectors": [{"name": "test_set_1", "k": "465b5ce8"}]}),
                encoding="utf-8",
            )

            db_path = tmp_kb / "index" / "kb.db"
            stats1 = build_index.build_index(tmp_kb, db_path)
            stats2 = build_index.build_index(tmp_kb, db_path)
            self.assertEqual(stats1["total_docs"], stats2["total_docs"])
            self.assertGreater(stats1["total_docs"], 60)

            hits_spec = build_index.search_index(db_path, "Option 3x", kind="spec")
            self.assertEqual(len(hits_spec), 1)
            self.assertEqual(hits_spec[0]["section"], "8.2.5")

            hits_asn = build_index.search_index(db_path, "id-NRUESecurityCapabilities", kind="asn1")
            self.assertEqual(len(hits_asn), 1)

            hits_vec = build_index.search_index(db_path, "test_set_1", kind="vector")
            self.assertEqual(len(hits_vec), 1)

    def test_vector_subarrays_and_underscore_fts_search(self) -> None:
        db_path = KB_DIR / "index" / "kb.db"
        build_index.build_index(KB_DIR, db_path)
        svc = kb_mcp_server.KnowledgeBaseService(kb_dir=KB_DIR, db_path=db_path)

        # Verify lookup_s1ap_ie(id=80) returns id-UEIdentityIndexValue
        ie80 = svc.lookup_s1ap_ie(ie_id=80)
        self.assertEqual(ie80["count"], 1)
        self.assertEqual(ie80["matches"][0]["constant"], "id-UEIdentityIndexValue")
        self.assertEqual(ie80["matches"][0]["section"], "9.2.3.10")

        # Verify get_golden_vector discovers *_vectors sub-arrays
        if (KB_DIR / "vectors").is_dir():
            for needle in ("128-EEA2", "TS 35.218", "TS 35.223"):
                res = svc.get_golden_vector(layer="crypto", name=needle)
                self.assertGreaterEqual(
                    res["count"],
                    1,
                    f"Expected get_golden_vector(layer='crypto', name={needle!r}) to match",
                )
                self.assertTrue(
                    any("matches" in entry and len(entry["matches"]) >= 1 for entry in res["vectors"]),
                    f"Expected sub-array matches for {needle!r}: {res}",
                )

            # Verify FTS5 finds underscore-delimited vector names & algorithm tokens
            for query in ("AttachRequest", "GPDU", "EEA2"):
                sres = svc.search_3gpp_spec(query=query, kind="vector", top_k=5)
                self.assertGreaterEqual(
                    sres["count"],
                    1,
                    f"Expected search_3gpp_spec({query!r}, kind='vector') to return hits",
                )

    def test_mcp_server_stdio_roundtrip_newline_and_framed(self) -> None:
        # Ensure index exists
        build_index.build_index(KB_DIR, KB_DIR / "index" / "kb.db")

        # 1) Newline-delimited JSON-RPC subprocess round-trip
        requests = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "lookup_s1ap_procedure", "arguments": {"id": 17}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "lookup_s1ap_ie", "arguments": {"name": "NRUESecurityCapabilities"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "lookup_nas_msg", "arguments": {"msg_type": "0xc1"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "search_3gpp_spec", "arguments": {"query": "E-RABModificationIndication", "top_k": 5}},
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "get_golden_vector", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "decode_hex_with_tshark", "arguments": {"protocol": "s1ap", "hex_data": "001100"}},
            },
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "kb_mcp_server.py")],
            input=stdin_payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=True,
        )
        responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        # 8 requests with ids (notification produces no response)
        self.assertEqual(len(responses), 8)
        by_id = {r["id"]: r for r in responses}

        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], kb_mcp_server.SERVER_NAME)
        self.assertEqual(len(by_id[2]["result"]["tools"]), 6)

        p17 = json.loads(by_id[3]["result"]["content"][0]["text"])
        self.assertEqual(p17["matches"][0]["name"], "S1Setup")

        ie_nr = json.loads(by_id[4]["result"]["content"][0]["text"])
        self.assertEqual(ie_nr["matches"][0]["id"], 269)

        nas_c1 = json.loads(by_id[5]["result"]["content"][0]["text"])
        self.assertEqual(nas_c1["matches"][0]["name"], "Activate default EPS bearer context request")

        search_res = json.loads(by_id[6]["result"]["content"][0]["text"])
        self.assertGreaterEqual(search_res["count"], 1)

        vec_res = json.loads(by_id[7]["result"]["content"][0]["text"])
        self.assertIn("vectors", vec_res)

        tshark_res = json.loads(by_id[8]["result"]["content"][0]["text"])
        self.assertIn("available", tshark_res)

        # 2) Content-Length framed JSON-RPC subprocess round-trip
        ping_body = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
        framed_in = f"Content-Length: {len(ping_body)}\r\n\r\n".encode("ascii") + ping_body
        proc2 = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "kb_mcp_server.py")],
            input=framed_in,
            capture_output=True,
            timeout=15,
            check=True,
        )
        self.assertTrue(proc2.stdout.startswith(b"Content-Length:"))
        _, _, resp_json = proc2.stdout.partition(b"\r\n\r\n")
        self.assertEqual(json.loads(resp_json.decode("utf-8")), {"jsonrpc": "2.0", "id": 99, "result": {}})


if __name__ == "__main__":
    unittest.main()

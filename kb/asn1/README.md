# S1AP ASN.1 Modules (`kb/asn1/`)

This directory holds clean ASN.1 source modules extracted from **3GPP TS 36.413 Section 9.3** (S1AP) for protocol validation, code generation, and FTS5/MCP lookup.

## Files

- `S1AP-Constants-Subset.asn`: Checked-in Release 15/16 excerpt of `S1AP-CommonDataTypes`, `S1AP-Constants`, and core `S1AP-PDU-Descriptions` covering all primary LTE and EN-DC Option 3x procedures and ProtocolIE-IDs. Enables immediate offline testing of ASN.1 extraction, linting, and indexing before downloading the full TS 36.413 `.docx`.
- Full extracted modules (generated after downloading TS 36.413 via `fetch_specs.py`):
  - `S1AP-PDU-Descriptions.asn`
  - `S1AP-PDU-Contents.asn`
  - `S1AP-IEs.asn`
  - `S1AP-CommonDataTypes.asn`
  - `S1AP-Constants.asn`
  - `S1AP-Containers.asn`

## Extracting & Validating ASN.1

```powershell
python kb/tools/extract_asn1.py kb/raw/ts-36.413/36413-fe0.docx --out-dir kb/asn1
python kb/tools/extract_asn1.py kb/asn1/S1AP-Constants-Subset.asn --validate-only
```

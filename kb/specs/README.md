# Local 3GPP & IETF Specification Extracts (`kb/specs/`)

This directory stores structured Markdown specification summaries and parsed clause documents derived from the authoritative 3GPP Release 15/16 and IETF specifications locked in [`kb/manifest.yaml`](../manifest.yaml).

## Directory Layout

- `ts-*.md` / `rfc-*.md`: Curated high-signal technical reference digests (bit layouts, procedure call flows, timer tables, security derivations) checked into Git for immediate zero-network access.
- `ts-36.413/`, `ts-24.301/`, etc. (optional generated subdirectories): Full clause-by-clause Markdown generated from official `.docx` archives via:

```powershell
python kb/tools/fetch_specs.py --list
python kb/tools/fetch_specs.py --spec ts-36.413
python kb/tools/parse_docx_to_md.py kb/raw/ts-36.413/36413-fe0.docx --out kb/specs/ts-36.413/36413.md
```

## Full-Text Indexing & MCP Search

Run the indexer whenever files are added or updated:

```powershell
python kb/tools/build_index.py
```

The generated SQLite FTS5 database at `kb/index/kb.db` (gitignored) powers the local MCP Server (`kb/tools/kb_mcp_server.py`) for sub-50ms spec lookup during Rust protocol stack development.

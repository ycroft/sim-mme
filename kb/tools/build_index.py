#!/usr/bin/env python3
"""Build local SQLite FTS5 (BM25) search index at kb/index/kb.db.

Indexes:
- kb/specs/**/*.md      (split by Markdown headings)
- kb/dictionaries/*.json (each procedure/IE/cause/NAS message/QCI entry)
- kb/asn1/*.asn          (each ASN.1 module)
- kb/vectors/**/*.json   (golden vectors if present)

Pure Python 3.13 standard library. Idempotent and safe to re-run at any time.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any

# Support running both as `python kb/tools/build_index.py` and `import kb.tools.build_index`
THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from extract_asn1 import extract_asn1_modules  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_KB_DIR = REPO_ROOT / "kb"
DEFAULT_DB_PATH = DEFAULT_KB_DIR / "index" / "kb.db"

SPEC_ID_RE = re.compile(r"((?:ts|tr)-\d{2}\.\d{3}|rfc-\d{4})", re.IGNORECASE)
SECTION_NUM_RE = re.compile(r"^(\d+(?:\.\d+)*)\b")


def _infer_spec_from_path(path: Path) -> str:
    m = SPEC_ID_RE.search(path.as_posix())
    if m:
        return m.group(1).upper().replace("-", " ")
    return path.stem


def _chunk_markdown(path: Path, kb_dir: Path) -> list[dict[str, str]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    rel = path.relative_to(kb_dir).as_posix()
    spec = _infer_spec_from_path(path)
    chunks: list[dict[str, str]] = []

    current_title = path.stem
    current_section = ""
    current_lines: list[str] = []

    def flush() -> None:
        body = "\n".join(current_lines).strip()
        if not body:
            return
        chunks.append(
            {
                "kind": "spec",
                "spec": spec,
                "section": current_section,
                "title": current_title,
                "source_path": rel,
                "content": body,
            }
        )

    for line in text.splitlines():
        if re.match(r"^#{1,4}\s+", line):
            flush()
            heading = re.sub(r"^#{1,4}\s+", "", line).strip()
            sec_m = SECTION_NUM_RE.match(heading)
            current_section = sec_m.group(1) if sec_m else ""
            current_title = heading
            current_lines = [line]
        else:
            current_lines.append(line)
    flush()
    return chunks


def _index_dictionary_file(path: Path, kb_dir: Path) -> list[dict[str, str]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    rel = path.relative_to(kb_dir).as_posix()
    spec = str(raw.get("spec", path.stem))
    docs: list[dict[str, str]] = []

    if "procedures" in raw:
        for p in raw["procedures"]:
            title = f"Procedure {p['id']}: {p['name']} ({p['constant']})"
            body = json.dumps(p, ensure_ascii=False)
            docs.append(
                {
                    "kind": "dictionary",
                    "spec": spec,
                    "section": str(p.get("section", "")),
                    "title": title,
                    "source_path": rel,
                    "content": f"{title}\n{body}",
                }
            )
    elif "ies" in raw:
        for ie in raw["ies"]:
            title = f"ProtocolIE-ID {ie['id']}: {ie['name']} ({ie['constant']})"
            body = json.dumps(ie, ensure_ascii=False)
            docs.append(
                {
                    "kind": "dictionary",
                    "spec": spec,
                    "section": str(ie.get("section", "")),
                    "title": title,
                    "source_path": rel,
                    "content": f"{title}\n{body}",
                }
            )
    elif "choice_tags" in raw:
        for group_name in (
            "CauseRadioNetwork",
            "CauseTransport",
            "CauseNas",
            "CauseProtocol",
            "CauseMisc",
        ):
            grp = raw.get(group_name)
            if not isinstance(grp, dict):
                continue
            names = [item["name"] for item in grp.get("root", [])] + [
                item["name"] for item in grp.get("extensions", [])
            ]
            docs.append(
                {
                    "kind": "dictionary",
                    "spec": spec,
                    "section": str(raw.get("section", "9.2.1.3")),
                    "title": f"S1AP {group_name} Causes",
                    "source_path": rel,
                    "content": f"{group_name}: " + ", ".join(names) + "\n" + json.dumps(grp),
                }
            )
    elif "emm_messages" in raw or "esm_messages" in raw:
        for group, label in (
            ("emm_messages", "EMM"),
            ("esm_messages", "ESM"),
            ("security_header_types", "NAS Security Header"),
            ("emm_causes", "EMM Cause"),
            ("esm_causes", "ESM Cause"),
            ("key_ies", "NAS IE"),
        ):
            for entry in raw.get(group, []):
                name = entry.get("name", "")
                code = entry.get("hex", entry.get("iei", entry.get("code", "")))
                title = f"{label} {code}: {name}"
                docs.append(
                    {
                        "kind": "dictionary",
                        "spec": spec,
                        "section": str(entry.get("section", "")),
                        "title": title,
                        "source_path": rel,
                        "content": f"{title}\n{json.dumps(entry, ensure_ascii=False)}",
                    }
                )
    elif "profiles" in raw:
        for q in raw["profiles"]:
            title = f"QCI {q['qci']} ({q['resource_type']}): {q['example_services']}"
            docs.append(
                {
                    "kind": "dictionary",
                    "spec": spec,
                    "section": str(raw.get("section", "Table 6.1.7")),
                    "title": title,
                    "source_path": rel,
                    "content": f"{title}\n{json.dumps(q, ensure_ascii=False)}",
                }
            )
    else:
        docs.append(
            {
                "kind": "dictionary",
                "spec": spec,
                "section": "",
                "title": path.stem,
                "source_path": rel,
                "content": json.dumps(raw, ensure_ascii=False),
            }
        )

    return docs


def _index_asn1_file(path: Path, kb_dir: Path) -> list[dict[str, str]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    rel = path.relative_to(kb_dir).as_posix()
    modules = extract_asn1_modules(text)
    if not modules:
        return [
            {
                "kind": "asn1",
                "spec": "3GPP TS 36.413",
                "section": "9.3",
                "title": path.stem,
                "source_path": rel,
                "content": text,
            }
        ]
    docs: list[dict[str, str]] = []
    for mod in modules:
        docs.append(
            {
                "kind": "asn1",
                "spec": "3GPP TS 36.413",
                "section": "9.3",
                "title": mod.name,
                "source_path": rel,
                "content": mod.content,
            }
        )
    return docs


def iter_vector_lists(raw: Any) -> list[tuple[str, list[Any]]]:
    """Return (key, items) pairs for 'vectors' and any '*_vectors' list keys."""
    if not isinstance(raw, dict):
        return []
    groups: list[tuple[str, list[Any]]] = []
    for key, val in raw.items():
        if (key == "vectors" or key.endswith("_vectors")) and isinstance(val, list):
            groups.append((key, val))
    return groups


def _index_vector_file(path: Path, kb_dir: Path) -> list[dict[str, str]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    rel = path.relative_to(kb_dir).as_posix()
    layer = path.parent.name if path.parent != kb_dir / "vectors" else "general"
    spec = str(raw.get("spec", f"vector:{layer}")) if isinstance(raw, dict) else f"vector:{layer}"
    docs: list[dict[str, str]] = []

    groups = iter_vector_lists(raw)
    if groups:
        for group_key, vec_list in groups:
            for idx, vec in enumerate(vec_list):
                vname = (
                    vec.get("name", vec.get("id", f"{path.stem}#{idx}"))
                    if isinstance(vec, dict)
                    else f"{path.stem}#{idx}"
                )
                prefix = f"{layer}/{path.stem}" if group_key == "vectors" else f"{layer}/{path.stem}/{group_key}"
                docs.append(
                    {
                        "kind": "vector",
                        "spec": spec,
                        "section": layer,
                        "title": f"{prefix}: {vname}",
                        "source_path": rel,
                        "content": json.dumps(vec, ensure_ascii=False),
                    }
                )
    else:
        docs.append(
            {
                "kind": "vector",
                "spec": spec,
                "section": layer,
                "title": f"{layer}/{path.stem}",
                "source_path": rel,
                "content": json.dumps(raw, ensure_ascii=False),
            }
        )
    return docs


def collect_documents(kb_dir: Path = DEFAULT_KB_DIR) -> list[dict[str, str]]:
    """Collect all indexable KB documents from specs, dictionaries, asn1, vectors."""
    docs: list[dict[str, str]] = []

    specs_dir = kb_dir / "specs"
    if specs_dir.is_dir():
        for md_path in sorted(specs_dir.rglob("*.md")):
            docs.extend(_chunk_markdown(md_path, kb_dir))

    dicts_dir = kb_dir / "dictionaries"
    if dicts_dir.is_dir():
        for json_path in sorted(dicts_dir.glob("*.json")):
            docs.extend(_index_dictionary_file(json_path, kb_dir))

    asn1_dir = kb_dir / "asn1"
    if asn1_dir.is_dir():
        for asn_path in sorted(asn1_dir.glob("*.asn")):
            docs.extend(_index_asn1_file(asn_path, kb_dir))

    vectors_dir = kb_dir / "vectors"
    if vectors_dir.is_dir():
        for vec_path in sorted(vectors_dir.rglob("*.json")):
            docs.extend(_index_vector_file(vec_path, kb_dir))

    return docs


def build_index(
    kb_dir: Path = DEFAULT_KB_DIR,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Rebuild SQLite FTS5 database cleanly and return build statistics."""
    if db_path is None:
        db_path = kb_dir / "index" / "kb.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)

    docs = collect_documents(kb_dir)
    tmp_path = db_path.with_suffix(".db.tmp")
    if tmp_path.exists():
        tmp_path.unlink()

    conn = sqlite3.connect(str(tmp_path))
    try:
        conn.execute("PRAGMA journal_mode=DELETE;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(
            """
            CREATE TABLE meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE docs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                spec TEXT NOT NULL,
                section TEXT NOT NULL,
                title TEXT NOT NULL,
                source_path TEXT NOT NULL,
                content TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIRTUAL TABLE docs_fts USING fts5(
                title,
                content,
                spec,
                section,
                kind,
                source_path,
                content='docs',
                content_rowid='id',
                tokenize='unicode61 tokenchars ''-'''
            )
            """
        )

        with conn:
            conn.executemany(
                """
                INSERT INTO docs (kind, spec, section, title, source_path, content)
                VALUES (:kind, :spec, :section, :title, :source_path, :content)
                """,
                docs,
            )
            conn.execute("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')")
            now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
            counts: dict[str, int] = {}
            for d in docs:
                counts[d["kind"]] = counts.get(d["kind"], 0) + 1
            meta_rows = [
                ("built_at", now_utc),
                ("total_docs", str(len(docs))),
                ("counts_json", json.dumps(counts)),
            ]
            conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", meta_rows)
    finally:
        conn.close()

    os.replace(tmp_path, db_path)

    counts_summary: dict[str, int] = {}
    for d in docs:
        counts_summary[d["kind"]] = counts_summary.get(d["kind"], 0) + 1

    return {
        "db_path": str(db_path),
        "total_docs": len(docs),
        "counts": counts_summary,
    }


def _escape_fts5_query(query: str) -> str:
    tokens = [tok.strip().replace('"', '""') for tok in query.split() if tok.strip()]
    if not tokens:
        return '""'
    return " ".join(f'"{tok}"' for tok in tokens)


def search_index(
    db_path: Path,
    query: str,
    *,
    spec: str | None = None,
    kind: str | None = None,
    top_k: int = 10,
) -> list[dict[str, Any]]:
    """Run BM25 full-text search against kb.db."""
    if not query or not query.strip():
        return []
    top_k = max(1, min(int(top_k), 50))

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        where_clauses = ["docs_fts MATCH ?"]
        params: list[Any] = []
        if spec:
            where_clauses.append("LOWER(docs.spec) LIKE ?")
            params.append(f"%{spec.strip().lower()}%")
        if kind:
            where_clauses.append("LOWER(docs.kind) = ?")
            params.append(kind.strip().lower())

        sql = f"""
            SELECT
                docs.id,
                docs.kind,
                docs.spec,
                docs.section,
                docs.title,
                docs.source_path,
                snippet(docs_fts, 1, '[', ']', '...', 24) AS snippet,
                bm25(docs_fts, 4.0, 1.0, 2.0, 2.0, 0.5, 0.5) AS score
            FROM docs_fts
            JOIN docs ON docs.id = docs_fts.rowid
            WHERE {' AND '.join(where_clauses)}
            ORDER BY score ASC
            LIMIT ?
        """

        try:
            rows = conn.execute(sql, [query, *params, top_k]).fetchall()
        except sqlite3.OperationalError:
            safe_q = _escape_fts5_query(query)
            rows = conn.execute(sql, [safe_q, *params, top_k]).fetchall()

        if not rows:
            safe_q = _escape_fts5_query(query)
            if safe_q != query:
                rows = conn.execute(sql, [safe_q, *params, top_k]).fetchall()

        return [
            {
                "id": r["id"],
                "kind": r["kind"],
                "spec": r["spec"],
                "section": r["section"],
                "title": r["title"],
                "source_path": r["source_path"],
                "snippet": r["snippet"],
                "score": round(float(r["score"]), 4),
            }
            for r in rows
        ]
    finally:
        conn.close()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build the local 3GPP Knowledge Base SQLite FTS5 index."
    )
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
        help="Path to output SQLite DB (default: <kb-dir>/index/kb.db)",
    )
    parser.add_argument(
        "--query",
        type=str,
        default=None,
        help="Optional test search query to run after indexing",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress stdout summary")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    stats = build_index(args.kb_dir, args.db)
    if not args.quiet:
        print(
            f"Indexed {stats['total_docs']} documents into {stats['db_path']} "
            f"({json.dumps(stats['counts'])})"
        )
    if args.query:
        hits = search_index(Path(stats["db_path"]), args.query, top_k=5)
        print(json.dumps(hits, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

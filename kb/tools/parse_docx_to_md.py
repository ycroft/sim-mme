#!/usr/bin/env python3
"""Convert 3GPP .docx specifications to structured Markdown using stdlib only.

Parses WordprocessingML (`word/document.xml`) directly with `zipfile` and
`xml.etree.ElementTree`, preserving headings, paragraphs, and tables including
`gridSpan` (horizontal merge) and `vMerge` (vertical merge).
"""

from __future__ import annotations

import argparse
import io
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
W = f"{{{W_NS}}}"

HEADING_STYLE_RE = re.compile(r"^(?:Heading|Titre|Overskrift)\s*([1-6])$", re.IGNORECASE)
CLAUSE_HEADING_RE = re.compile(r"^(\d+(?:\.\d+){0,5})\s+\S")


def _clean_text(text: str) -> str:
    text = text.replace("\u00a0", " ")
    text = text.replace("\u2013", "-").replace("\u2014", "-")
    text = text.replace("\u2018", "'").replace("\u2019", "'")
    text = text.replace("\u201c", '"').replace("\u201d", '"')
    return text


def _extract_paragraph_text(p_elem: ET.Element) -> str:
    parts: list[str] = []
    for node in p_elem.iter():
        tag = node.tag
        if tag == f"{W}t" and node.text:
            parts.append(node.text)
        elif tag == f"{W}tab":
            parts.append("    ")
        elif tag in (f"{W}br", f"{W}cr"):
            parts.append("\n")
    return _clean_text("".join(parts)).strip()


def _detect_heading_level(p_elem: ET.Element, text: str) -> int | None:
    ppr = p_elem.find(f"{W}pPr")
    if ppr is not None:
        pstyle = ppr.find(f"{W}pStyle")
        if pstyle is not None:
            val = pstyle.attrib.get(f"{W}val", "")
            if val.lower() == "title":
                return 1
            m = HEADING_STYLE_RE.match(val)
            if m:
                return int(m.group(1))
        outline = ppr.find(f"{W}outlineLvl")
        if outline is not None:
            raw_lvl = outline.attrib.get(f"{W}val", "")
            if raw_lvl.isdigit():
                return min(6, int(raw_lvl) + 1)

    # Heuristic fallback only if paragraph has explicit short numbered heading form
    if len(text) <= 120 and "\n" not in text:
        m = CLAUSE_HEADING_RE.match(text)
        if m and ppr is not None and ppr.find(f"{W}numPr") is not None:
            depth = m.group(1).count(".") + 1
            return min(6, depth)
    return None


def _escape_md_cell(text: str) -> str:
    collapsed = " ".join(part.strip() for part in text.splitlines() if part.strip())
    return collapsed.replace("|", "\\|")


def _extract_table_markdown(tbl_elem: ET.Element) -> str:
    raw_rows: list[list[tuple[str, int, str | None]]] = []
    max_cols = 0

    for tr in tbl_elem.findall(f"{W}tr"):
        row_cells: list[tuple[str, int, str | None]] = []
        col_count = 0
        for tc in tr.findall(f"{W}tc"):
            tc_pr = tc.find(f"{W}tcPr")
            span = 1
            vmerge_state: str | None = None
            if tc_pr is not None:
                grid_span = tc_pr.find(f"{W}gridSpan")
                if grid_span is not None:
                    raw_span = grid_span.attrib.get(f"{W}val", "1")
                    if raw_span.isdigit():
                        span = max(1, int(raw_span))
                vmerge = tc_pr.find(f"{W}vMerge")
                if vmerge is not None:
                    vmerge_state = vmerge.attrib.get(f"{W}val", "continue")

            cell_lines = [
                _extract_paragraph_text(p) for p in tc.findall(f"{W}p")
            ]
            cell_text = _escape_md_cell("\n".join(line for line in cell_lines if line))
            row_cells.append((cell_text, span, vmerge_state))
            col_count += span
        if row_cells:
            raw_rows.append(row_cells)
            max_cols = max(max_cols, col_count)

    if not raw_rows or max_cols == 0:
        return ""

    # Expand gridSpan and propagate vMerge values from above
    grid: list[list[str]] = []
    for row_cells in raw_rows:
        expanded: list[str] = []
        col_idx = 0
        for text, span, vmerge_state in row_cells:
            effective = text
            if (
                vmerge_state == "continue"
                and not effective
                and grid
                and col_idx < len(grid[-1])
            ):
                effective = grid[-1][col_idx]
            for s in range(span):
                expanded.append(effective if s == 0 else "")
                col_idx += 1
        while len(expanded) < max_cols:
            expanded.append("")
        grid.append(expanded[:max_cols])

    lines: list[str] = []
    header = grid[0]
    lines.append("| " + " | ".join(header) + " |")
    lines.append("| " + " | ".join("---" for _ in header) + " |")
    for row in grid[1:]:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def parse_docx_bytes_to_markdown(data: bytes) -> str:
    """Convert raw .docx bytes into clean Markdown text."""
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("Invalid .docx archive: missing word/document.xml")
        xml_bytes = zf.read("word/document.xml")

    root = ET.fromstring(xml_bytes)
    body = root.find(f"{W}body")
    if body is None:
        return ""

    blocks: list[str] = []
    for child in body:
        if child.tag == f"{W}p":
            text = _extract_paragraph_text(child)
            if not text:
                continue
            level = _detect_heading_level(child, text)
            if level is not None:
                blocks.append(f"{'#' * level} {text}")
            else:
                blocks.append(text)
        elif child.tag == f"{W}tbl":
            table_md = _extract_table_markdown(child)
            if table_md:
                blocks.append(table_md)

    return "\n\n".join(blocks) + ("\n" if blocks else "")


def parse_docx_to_markdown(docx_path: Path) -> str:
    """Read a .docx file from disk and convert it to Markdown."""
    return parse_docx_bytes_to_markdown(docx_path.read_bytes())


def split_markdown_by_top_headings(markdown: str) -> list[tuple[str, str]]:
    """Split a Markdown document into (slug, content) pairs by H1/H2 sections."""
    sections: list[tuple[str, list[str]]] = []
    current_slug = "00-frontmatter"
    current_lines: list[str] = []

    for line in markdown.splitlines():
        if line.startswith("# ") or line.startswith("## "):
            if current_lines:
                sections.append((current_slug, current_lines))
            heading = line.lstrip("#").strip()
            slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", heading).strip("-").lower()
            current_slug = slug[:64] or f"section-{len(sections) + 1}"
            current_lines = [line]
        else:
            current_lines.append(line)

    if current_lines:
        sections.append((current_slug, current_lines))

    return [(slug, "\n".join(lines).strip() + "\n") for slug, lines in sections]


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Parse a 3GPP .docx specification into structured Markdown."
    )
    parser.add_argument("input_docx", type=Path, help="Input .docx file path")
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output Markdown file (writes to stdout if omitted)",
    )
    parser.add_argument(
        "--split-dir",
        type=Path,
        default=None,
        help="Optional directory to write chapter-split Markdown files",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if not args.input_docx.is_file():
        print(f"Input file not found: {args.input_docx}", file=sys.stderr)
        return 2

    md = parse_docx_to_markdown(args.input_docx)

    if args.split_dir is not None:
        args.split_dir.mkdir(parents=True, exist_ok=True)
        for idx, (slug, content) in enumerate(split_markdown_by_top_headings(md), 1):
            out_file = args.split_dir / f"{idx:02d}-{slug}.md"
            out_file.write_text(content, encoding="utf-8")
        print(f"Wrote chapter Markdown files to {args.split_dir}")
        return 0

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8")
        print(f"Wrote {len(md)} chars to {args.out}")
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

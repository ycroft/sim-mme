#!/usr/bin/env python3
"""Extract and validate 3GPP ASN.1 modules from .docx or .txt/.asn files.

Pure Python 3.13 standard library implementation. Extracts blocks spanning
`<ModuleName> ... DEFINITIONS ... ::= BEGIN ... END` and validates balanced
DEFINITIONS/BEGIN/END tokens and braces/parentheses.
"""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
W = f"{{{W_NS}}}"

MODULE_HEADER_RE = re.compile(
    r"^\s*([A-Z][A-Za-z0-9-]*)\s*(?:\{[^}]*\})?\s*$"
)
DEFINITIONS_RE = re.compile(
    r"\bDEFINITIONS\b.*::=", re.DOTALL
)
BEGIN_WORD_RE = re.compile(r"(?<![A-Za-z0-9-])BEGIN(?![A-Za-z0-9-])")
END_WORD_RE = re.compile(r"(?<![A-Za-z0-9-])END(?![A-Za-z0-9-])")
DEF_WORD_RE = re.compile(r"(?<![A-Za-z0-9-])DEFINITIONS(?![A-Za-z0-9-])")


@dataclass
class Asn1Module:
    name: str
    content: str
    start_line: int
    end_line: int
    errors: list[str]


def normalize_asn1_text(text: str) -> str:
    """Clean Word artefacts (smart dashes, NBSP, CRLF) from raw text."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("\u00a0", " ")
    text = text.replace("\u2013", "-").replace("\u2014", "-")
    text = text.replace("\u2018", "'").replace("\u2019", "'")
    text = text.replace("\u201c", '"').replace("\u201d", '"')
    return text


def strip_asn1_comments(text: str) -> str:
    """Strip `-- ...` single-line/inline ASN.1 comments for structural checks."""
    out_lines: list[str] = []
    for line in text.splitlines():
        idx = line.find("--")
        if idx != -1:
            line = line[:idx]
        out_lines.append(line)
    return "\n".join(out_lines)


def read_text_from_docx_bytes(data: bytes) -> str:
    """Extract plain paragraph text from a .docx archive."""
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("Invalid .docx archive: missing word/document.xml")
        xml_bytes = zf.read("word/document.xml")

    root = ET.fromstring(xml_bytes)
    lines: list[str] = []
    for p in root.iter(f"{W}p"):
        parts: list[str] = []
        for node in p.iter():
            if node.tag == f"{W}t" and node.text:
                parts.append(node.text)
            elif node.tag == f"{W}tab":
                parts.append("\t")
            elif node.tag in (f"{W}br", f"{W}cr"):
                parts.append("\n")
        lines.append("".join(parts))
    return normalize_asn1_text("\n".join(lines))


def read_source_text(path: Path) -> str:
    if path.suffix.lower() == ".docx":
        return read_text_from_docx_bytes(path.read_bytes())
    return normalize_asn1_text(path.read_text(encoding="utf-8"))


def validate_asn1_module(name: str, content: str) -> list[str]:
    """Validate structural integrity of an extracted ASN.1 module."""
    errors: list[str] = []
    code = strip_asn1_comments(content)

    def_count = len(DEF_WORD_RE.findall(code))
    begin_count = len(BEGIN_WORD_RE.findall(code))
    end_count = len(END_WORD_RE.findall(code))

    if def_count != 1:
        errors.append(f"{name}: expected 1 DEFINITIONS keyword, found {def_count}")
    if begin_count != 1:
        errors.append(f"{name}: expected 1 BEGIN keyword, found {begin_count}")
    if end_count != 1:
        errors.append(f"{name}: expected 1 END keyword, found {end_count}")

    if def_count == 1 and begin_count == 1 and end_count == 1:
        d_pos = DEF_WORD_RE.search(code).start()  # type: ignore[union-attr]
        b_pos = BEGIN_WORD_RE.search(code).start()  # type: ignore[union-attr]
        e_pos = END_WORD_RE.search(code).start()  # type: ignore[union-attr]
        if not (d_pos < b_pos < e_pos):
            errors.append(f"{name}: DEFINITIONS/BEGIN/END appear out of order")

    # Check balanced delimiters outside string literals
    stack: list[tuple[str, int]] = []
    pairs = {"{": "}", "(": ")", "[": "]"}
    closing = set(pairs.values())
    in_quote = False
    for lineno, line in enumerate(code.splitlines(), 1):
        for ch in line:
            if ch == '"':
                in_quote = not in_quote
                continue
            if in_quote:
                continue
            if ch in pairs:
                stack.append((pairs[ch], lineno))
            elif ch in closing:
                if not stack or stack[-1][0] != ch:
                    errors.append(f"{name}: unexpected '{ch}' at line {lineno}")
                else:
                    stack.pop()
    for expected, lineno in stack:
        errors.append(
            f"{name}: unclosed delimiter expecting '{expected}' opened at line {lineno}"
        )

    return errors


def extract_asn1_modules(text: str) -> list[Asn1Module]:
    """Extract all ASN.1 modules from normalized text."""
    text = normalize_asn1_text(text)
    lines = text.splitlines()
    modules: list[Asn1Module] = []

    # Locate each `DEFINITIONS ... ::=` anchor and scan backward for module name
    # and forward for matching standalone `END`.
    i = 0
    n = len(lines)
    while i < n:
        stripped = lines[i].strip()
        code_line = stripped.split("--", 1)[0].strip()
        if DEF_WORD_RE.search(code_line):
            # Walk backward up to 8 lines to find module identifier start
            start_idx = i
            mod_name = ""
            # Check if module name is on the same line before DEFINITIONS
            before_def = code_line.split("DEFINITIONS", 1)[0].strip()
            same_line_match = re.match(r"^([A-Z][A-Za-z0-9-]*)\b", before_def)
            if same_line_match:
                mod_name = same_line_match.group(1)
                start_idx = i
            else:
                for back in range(i - 1, max(-1, i - 10), -1):
                    cand = lines[back].strip().split("--", 1)[0].strip()
                    if not cand:
                        continue
                    m = re.match(r"^([A-Z][A-Za-z0-9-]*)\s*\{?", cand)
                    if m and m.group(1) not in ("BEGIN", "END", "IMPORTS", "EXPORTS"):
                        mod_name = m.group(1)
                        start_idx = back
                        break
            if not mod_name:
                mod_name = f"UnknownModule-{len(modules) + 1}"

            # Walk forward until a line whose code portion is END
            end_idx = None
            for fwd in range(i, n):
                fwd_code = lines[fwd].strip().split("--", 1)[0].strip()
                if fwd_code == "END":
                    end_idx = fwd
                    break

            if end_idx is None:
                # Unclosed module: capture to EOF and let validator report missing END
                end_idx = n - 1

            content = "\n".join(lines[start_idx : end_idx + 1]).strip() + "\n"
            errors = validate_asn1_module(mod_name, content)
            modules.append(
                Asn1Module(
                    name=mod_name,
                    content=content,
                    start_line=start_idx + 1,
                    end_line=end_idx + 1,
                    errors=errors,
                )
            )
            i = end_idx + 1
            continue
        i += 1

    return modules


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Extract and lint ASN.1 modules from 3GPP .docx/.txt/.asn files."
    )
    parser.add_argument("input_path", type=Path, help="Input .docx, .txt, or .asn file")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Write each extracted module to <out-dir>/<ModuleName>.asn",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate ASN.1 modules without writing files",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON summary",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if not args.input_path.is_file():
        print(f"Input file not found: {args.input_path}", file=sys.stderr)
        return 2

    text = read_source_text(args.input_path)
    modules = extract_asn1_modules(text)
    if not modules:
        print(f"No ASN.1 modules found in {args.input_path}", file=sys.stderr)
        return 1

    has_errors = any(m.errors for m in modules)

    if args.out_dir is not None and not args.validate_only:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        for mod in modules:
            out_file = args.out_dir / f"{mod.name}.asn"
            out_file.write_text(mod.content, encoding="utf-8")

    if args.json:
        summary = [
            {
                "name": m.name,
                "start_line": m.start_line,
                "end_line": m.end_line,
                "lines": len(m.content.splitlines()),
                "valid": not m.errors,
                "errors": m.errors,
            }
            for m in modules
        ]
        print(json.dumps(summary, indent=2))
    else:
        for m in modules:
            status = "OK" if not m.errors else "INVALID"
            print(
                f"[{status:7s}] {m.name} (lines {m.start_line}-{m.end_line}, "
                f"{len(m.content.splitlines())} lines)"
            )
            for err in m.errors:
                print(f"          ERROR: {err}")

    return 1 if has_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())

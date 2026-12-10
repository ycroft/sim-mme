#!/usr/bin/env python3
"""Fetch official 3GPP / IETF specifications listed in kb/manifest.yaml.

Works with pure Python 3.13 standard library (no PyYAML required; uses PyYAML
automatically if installed, otherwise uses a built-in manifest YAML parser).
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "kb" / "manifest.yaml"


def _unquote(value: str) -> Any:
    val = value.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        return val[1:-1]
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    if val.lower() in ("null", "~"):
        return None
    if val.isdigit():
        return int(val)
    return val


def parse_manifest_yaml_stdlib(text: str) -> dict[str, Any]:
    """Minimal stdlib YAML parser tailored for kb/manifest.yaml structure."""
    data: dict[str, Any] = {}
    current_list_key: str | None = None
    current_item: dict[str, Any] | None = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(line) - len(line.lstrip(" "))

        if indent == 0 and ":" in stripped and not stripped.startswith("- "):
            key, _, rest = stripped.partition(":")
            key = key.strip()
            rest = rest.strip()
            current_item = None
            if rest == "":
                data[key] = []
                current_list_key = key
            else:
                data[key] = _unquote(rest)
                current_list_key = None
        elif current_list_key is not None and stripped.startswith("- "):
            item_body = stripped[2:].strip()
            current_item = {}
            data[current_list_key].append(current_item)
            if ":" in item_body:
                k, _, v = item_body.partition(":")
                current_item[k.strip()] = _unquote(v)
        elif current_item is not None and ":" in stripped:
            k, _, v = stripped.partition(":")
            current_item[k.strip()] = _unquote(v)

    return data


def load_manifest(path: Path = DEFAULT_MANIFEST) -> dict[str, Any]:
    """Load kb/manifest.yaml via PyYAML if available, else stdlib fallback."""
    text = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        if isinstance(loaded, dict):
            return loaded
    except ImportError:
        pass
    return parse_manifest_yaml_stdlib(text)


def filename_from_url(url: str, fallback: str) -> str:
    tail = url.rstrip("/").rsplit("/", 1)[-1]
    return tail or fallback


def fetch_spec(
    spec: dict[str, Any],
    out_dir: Path,
    *,
    dry_run: bool = False,
    extract: bool = False,
    timeout: int = 30,
) -> dict[str, Any]:
    """Download one specification entry into out_dir/<spec_id>/."""
    spec_id = str(spec["id"])
    url = str(spec["url"])
    target_dir = out_dir / spec_id
    fname = filename_from_url(url, f"{spec_id}.bin")
    dest_file = target_dir / fname

    result: dict[str, Any] = {
        "id": spec_id,
        "number": spec.get("number", spec_id),
        "version": spec.get("version", ""),
        "url": url,
        "destination": str(dest_file),
        "status": "dry-run" if dry_run else "pending",
    }

    if dry_run:
        return result

    target_dir.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "mme-simulator-kb-fetcher/1.0 (+3GPP-Rel15)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = resp.read()
        dest_file.write_bytes(payload)
        result["bytes"] = len(payload)
        result["status"] = "downloaded"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        result["status"] = "error"
        result["error"] = str(exc)
        return result

    if extract and dest_file.suffix.lower() == ".zip":
        with zipfile.ZipFile(dest_file, "r") as zf:
            members = zf.namelist()
            zf.extractall(target_dir)
            result["extracted_files"] = members

    return result


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="List or download 3GPP/IETF specs locked in kb/manifest.yaml."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="Path to manifest.yaml (default: kb/manifest.yaml)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Override download directory (default: raw_dir from manifest)",
    )
    parser.add_argument(
        "--spec",
        action="append",
        default=[],
        help="Filter by spec id (repeatable or comma-separated, e.g. ts-36.413)",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List all specifications locked in the manifest and exit",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show planned download URLs and destination paths without network I/O",
    )
    parser.add_argument(
        "--extract",
        action="store_true",
        help="Automatically extract downloaded .zip archives",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="HTTP timeout in seconds (default: 30)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    manifest = load_manifest(args.manifest)
    specs: list[dict[str, Any]] = manifest.get("specs", [])

    wanted: set[str] = set()
    for item in args.spec:
        for part in item.split(","):
            part = part.strip().lower()
            if part:
                wanted.add(part)

    if wanted:
        specs = [
            s
            for s in specs
            if str(s.get("id", "")).lower() in wanted
            or str(s.get("number", "")).lower() in wanted
        ]
        if not specs:
            print(f"No matching specs found for filter: {sorted(wanted)}", file=sys.stderr)
            return 2

    if args.list:
        if args.json:
            print(json.dumps(specs, indent=2))
        else:
            print(
                f"Baseline: {manifest.get('baseline', 'unknown')} ({len(specs)} specs)"
            )
            for s in specs:
                print(
                    f"  {s.get('id', ''):12s}  {s.get('number', ''):10s}  "
                    f"v{s.get('version', ''):8s}  {s.get('title', '')}"
                )
        return 0

    raw_dir = args.out_dir
    if raw_dir is None:
        raw_dir = REPO_ROOT / str(manifest.get("raw_dir", "kb/raw"))

    results = [
        fetch_spec(
            s,
            raw_dir,
            dry_run=args.dry_run,
            extract=args.extract,
            timeout=args.timeout,
        )
        for s in specs
    ]

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            status = r["status"]
            extra = f" ({r['bytes']} bytes)" if "bytes" in r else ""
            if "error" in r:
                extra = f" ERROR: {r['error']}"
            print(f"[{status:10s}] {r['id']:12s} -> {r['destination']}{extra}")
            if args.dry_run:
                print(f"             URL: {r['url']}")

    return 1 if any(r["status"] == "error" for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())

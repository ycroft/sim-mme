#!/usr/bin/env python3
"""
Unified One-Click Test & CI Verification Runner for `mme-simulator`.

Runs every test layer in the repository sequentially in a deterministic,
port-conflict-free order and exits with code 0 only if all selected suites pass:

  1. rust-test      - `cargo test --workspace` (unit, crypto vectors, golden codecs, 6-crate proptest fuzz, dual-eNB E2E, 32 eNB/2048 UE scale)
  2. rust-clippy    - `cargo clippy --workspace --all-targets -- -D warnings`
  3. rust-lksctp    - `cargo check -p mme-transport --features lksctp --all-targets`
  4. rust-build-cli - `cargo build -p mme-cli` (fresh debug binary for tshark & live system tests)
  5. tshark-verify  - `mme-sim dump-tshark-matrix` + Wireshark `tshark` 3GPP/SCTP/PCAPNG cross-verification
  6. kb-tests       - Local 3GPP KB FTS5 index build, unit tests, and MCP server `--self-test`
  7. autotest-unit  - Python `pytest` framework unit tests + full 41-case collection check
  8. web-check      - `node --check` on `web/i18n.js` & `web/app.js` + `zh-CN`/`en-US` key/placeholder parity
  9. sys-webui-api  - 23 live Web UI, REST/WS/Prometheus, Control Plane, Traffic, Fault & PCAPNG E2E tests
 10. sys-chaos      - 5 live abrupt-kill chaos, disconnect latency, clobber-race & zero-leak churn tests
 11. gtpu-bench     - (Opt-in via --include-bench) Release-mode S1-U GTP-U throughput benchmark

Usage:
  python scripts/run_all_tests.py
  python scripts/run_all_tests.py --fast
  python scripts/run_all_tests.py --only rust-test,tshark-verify,web-check
  python scripts/run_all_tests.py --skip sys-chaos --json-report ci_report.json
  python scripts/run_all_tests.py --include-bench
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

REPO_ROOT = Path(__file__).resolve().parent.parent


@dataclasses.dataclass
class SuiteResult:
    name: str
    description: str
    status: str  # PASS | FAIL | SKIP
    duration_sec: float
    exit_code: int
    detail: str = ""
    stdout_tail: str = ""
    stderr_tail: str = ""


def _mme_sim_debug_bin() -> Path:
    exe = "mme-sim.exe" if os.name == "nt" else "mme-sim"
    return REPO_ROOT / "target" / "debug" / exe


def _find_tshark() -> str | None:
    found = shutil.which("tshark")
    if found:
        return found
    if os.name == "nt":
        default_win = Path(r"C:\Program Files\Wireshark\tshark.exe")
        if default_win.is_file():
            return str(default_win)
    return None


def _run_cmd(
    cmd: list[str],
    *,
    verbose: bool,
    timeout: int = 600,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    merged_env = os.environ.copy()
    merged_env.setdefault("PYTHONUTF8", "1")
    merged_env.setdefault("PYTHONIOENCODING", "utf-8")
    if env:
        merged_env.update(env)

    if verbose:
        print(f"    $ {' '.join(cmd)}", flush=True)
        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            env=merged_env,
            timeout=timeout,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        return proc.returncode, "", ""

    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=merged_env,
        capture_output=True,
        timeout=timeout,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.returncode, proc.stdout, proc.stderr


def _tail(text: str, max_lines: int = 25) -> str:
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return ""
    return "\n".join(lines[-max_lines:])


def _run_step_list(
    name: str,
    description: str,
    commands: list[list[str]],
    *,
    verbose: bool,
    timeout: int = 600,
) -> SuiteResult:
    t0 = time.monotonic()
    last_out = ""
    last_err = ""
    for cmd in commands:
        try:
            rc, out, err = _run_cmd(cmd, verbose=verbose, timeout=timeout)
        except FileNotFoundError as exc:
            return SuiteResult(
                name=name,
                description=description,
                status="FAIL",
                duration_sec=time.monotonic() - t0,
                exit_code=127,
                detail=f"command not found: {cmd[0]} ({exc})",
            )
        except subprocess.TimeoutExpired:
            return SuiteResult(
                name=name,
                description=description,
                status="FAIL",
                duration_sec=time.monotonic() - t0,
                exit_code=124,
                detail=f"command timed out after {timeout}s: {' '.join(cmd)}",
            )
        last_out, last_err = out, err
        if rc != 0:
            return SuiteResult(
                name=name,
                description=description,
                status="FAIL",
                duration_sec=time.monotonic() - t0,
                exit_code=rc,
                detail=f"failed command: {' '.join(cmd)}",
                stdout_tail=_tail(out),
                stderr_tail=_tail(err),
            )

    return SuiteResult(
        name=name,
        description=description,
        status="PASS",
        duration_sec=time.monotonic() - t0,
        exit_code=0,
        detail="ok",
        stdout_tail=_tail(last_out, 8),
    )


def suite_rust_test(args: argparse.Namespace) -> SuiteResult:
    return _run_step_list(
        "rust-test",
        "Rust workspace unit, crypto vectors, golden codecs, 6-crate fuzz, E2E & 32eNB/2048UE scale",
        [["cargo", "test", "--workspace"]],
        verbose=args.verbose,
        timeout=600,
    )


def suite_rust_clippy(args: argparse.Namespace) -> SuiteResult:
    return _run_step_list(
        "rust-clippy",
        "Rust workspace strict Clippy (-D warnings, all targets)",
        [["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]],
        verbose=args.verbose,
        timeout=600,
    )


def suite_rust_lksctp(args: argparse.Namespace) -> SuiteResult:
    return _run_step_list(
        "rust-lksctp",
        "Cross-platform feature-gate check (mme-transport --features lksctp)",
        [["cargo", "check", "-p", "mme-transport", "--features", "lksctp", "--all-targets"]],
        verbose=args.verbose,
        timeout=300,
    )


def suite_rust_build_cli(args: argparse.Namespace) -> SuiteResult:
    return _run_step_list(
        "rust-build-cli",
        "Build fresh debug mme-sim binary for tshark & live system tests",
        [["cargo", "build", "-p", "mme-cli"]],
        verbose=args.verbose,
        timeout=600,
    )


def suite_tshark_verify(args: argparse.Namespace) -> SuiteResult:
    desc = "Wireshark tshark 3GPP S1AP (52 PDUs), NAS, GTP-U, SCTP & 3-interface PCAPNG verification"
    t0 = time.monotonic()
    tshark_bin = _find_tshark()
    if tshark_bin is None:
        if args.allow_missing_tshark:
            return SuiteResult(
                name="tshark-verify",
                description=desc,
                status="SKIP",
                duration_sec=time.monotonic() - t0,
                exit_code=0,
                detail="tshark not installed (skipped via --allow-missing-tshark)",
            )
        return SuiteResult(
            name="tshark-verify",
            description=desc,
            status="FAIL",
            duration_sec=time.monotonic() - t0,
            exit_code=127,
            detail="tshark not found on PATH or default Wireshark directory (pass --allow-missing-tshark to skip)",
        )

    mme_bin = _mme_sim_debug_bin()
    if not mme_bin.is_file():
        build_res = suite_rust_build_cli(args)
        if build_res.status != "PASS":
            return SuiteResult(
                name="tshark-verify",
                description=desc,
                status="FAIL",
                duration_sec=time.monotonic() - t0,
                exit_code=build_res.exit_code,
                detail=f"prerequisite mme-sim build failed: {build_res.detail}",
                stdout_tail=build_res.stdout_tail,
                stderr_tail=build_res.stderr_tail,
            )

    with tempfile.TemporaryDirectory(prefix="mme_ci_tshark_") as tmp:
        matrix_json = Path(tmp) / "tshark_matrix.json"
        e2e_pcap = Path(tmp) / "tshark_e2e.pcapng"
        res = _run_step_list(
            "tshark-verify",
            desc,
            [
                [
                    str(mme_bin),
                    "dump-tshark-matrix",
                    "--out",
                    str(matrix_json),
                    "--pcap-out",
                    str(e2e_pcap),
                ],
                [
                    sys.executable,
                    "scripts/tshark_cross_verify.py",
                    "--vectors-json",
                    str(matrix_json),
                    "--pcap",
                    str(e2e_pcap),
                    "--check-mcp",
                ],
            ],
            verbose=args.verbose,
            timeout=300,
        )
        res.duration_sec = time.monotonic() - t0
        return res


def suite_kb_tests(args: argparse.Namespace) -> SuiteResult:
    return _run_step_list(
        "kb-tests",
        "Local 3GPP KB FTS5 index build, Python unit tests & MCP server self-test",
        [
            [sys.executable, "kb/tools/build_index.py"],
            [sys.executable, "-m", "unittest", "kb/tools/test_kb_tools.py", "-v"],
            [sys.executable, "kb/tools/kb_mcp_server.py", "--self-test"],
        ],
        verbose=args.verbose,
        timeout=180,
    )


def suite_autotest_unit(args: argparse.Namespace) -> SuiteResult:
    return _run_step_list(
        "autotest-unit",
        "Python pytest autotest framework unit tests & full suite collection",
        [
            [sys.executable, "-m", "pytest", "autotest/cases/test_00_framework_unit.py", "-v"],
            [sys.executable, "-m", "pytest", "autotest", "--collect-only", "-q"],
        ],
        verbose=args.verbose,
        timeout=180,
    )


def suite_web_check(args: argparse.Namespace) -> SuiteResult:
    desc = "Web Console JS syntax (node --check) + zh-CN/en-US i18n key & placeholder parity"
    parity_js = (
        "const i18n = require('./web/i18n.js');"
        "const zh = i18n.DICTIONARIES['zh-CN'];"
        "const en = i18n.DICTIONARIES['en-US'];"
        "const zhKeys = Object.keys(zh).sort();"
        "const enKeys = Object.keys(en).sort();"
        "const onlyZh = zhKeys.filter(k => !Object.prototype.hasOwnProperty.call(en, k));"
        "const onlyEn = enKeys.filter(k => !Object.prototype.hasOwnProperty.call(zh, k));"
        "const ph = s => [...String(s).matchAll(/\\{(\\w+)\\}/g)].map(m => m[1]).sort().join(',');"
        "const phDiff = zhKeys.filter(k => en[k] !== undefined && ph(zh[k]) !== ph(en[k]));"
        "if (onlyZh.length || onlyEn.length || phDiff.length) {"
        "  console.error(JSON.stringify({onlyZh, onlyEn, phDiff})); process.exit(1);"
        "}"
        "console.log('i18n parity OK: ' + zhKeys.length + ' symmetric keys');"
    )
    return _run_step_list(
        "web-check",
        desc,
        [
            ["node", "--check", "web/i18n.js"],
            ["node", "--check", "web/app.js"],
            ["node", "-e", parity_js],
        ],
        verbose=args.verbose,
        timeout=60,
    )


def suite_sys_webui_api(args: argparse.Namespace) -> SuiteResult:
    desc = "23 live Web UI, REST/WS/Prometheus, Control Plane, Traffic, Fault & PCAPNG E2E tests"
    mme_bin = _mme_sim_debug_bin()
    cmds: list[list[str]] = []
    if not mme_bin.is_file():
        cmds.append(["cargo", "build", "-p", "mme-cli"])
    cmds.append([sys.executable, "scripts/system_test_webui_api.py"])
    return _run_step_list("sys-webui-api", desc, cmds, verbose=args.verbose, timeout=300)


def suite_sys_chaos(args: argparse.Namespace) -> SuiteResult:
    desc = "5 live abrupt-kill chaos, disconnect latency, clobber-race & zero-leak churn tests"
    mme_bin = _mme_sim_debug_bin()
    cmds: list[list[str]] = []
    if not mme_bin.is_file():
        cmds.append(["cargo", "build", "-p", "mme-cli"])
    cmds.append([sys.executable, "scripts/system_test_chaos.py"])
    return _run_step_list("sys-chaos", desc, cmds, verbose=args.verbose, timeout=300)


def suite_gtpu_bench(args: argparse.Namespace) -> SuiteResult:
    return _run_step_list(
        "gtpu-bench",
        "Release-mode S1-U GTP-U high-throughput benchmark (CBR 1 Gbps & MaxRate)",
        [["cargo", "run", "--release", "-p", "mme-gtpu", "--example", "gtpu_bench"]],
        verbose=args.verbose,
        timeout=300,
    )


ALL_SUITES: list[tuple[str, bool, Callable[[argparse.Namespace], SuiteResult], str]] = [
    # (name, default_enabled, runner, short_help)
    ("rust-test", True, suite_rust_test, "cargo test --workspace (all 12 crates, fuzz, E2E, scale)"),
    ("rust-clippy", True, suite_rust_clippy, "cargo clippy --workspace --all-targets -- -D warnings"),
    ("rust-lksctp", True, suite_rust_lksctp, "cargo check -p mme-transport --features lksctp"),
    ("rust-build-cli", True, suite_rust_build_cli, "cargo build -p mme-cli (debug binary)"),
    ("tshark-verify", True, suite_tshark_verify, "Wireshark tshark 3GPP/SCTP/PCAPNG cross-verification"),
    ("kb-tests", True, suite_kb_tests, "Local 3GPP KB index, unit tests & MCP self-test"),
    ("autotest-unit", True, suite_autotest_unit, "Python pytest framework unit tests & collection"),
    ("web-check", True, suite_web_check, "Web UI JS syntax & zh-CN/en-US i18n parity check"),
    ("sys-webui-api", True, suite_sys_webui_api, "23 live Web UI & control-plane system tests"),
    ("sys-chaos", True, suite_sys_chaos, "5 live abrupt-kill chaos & lifecycle system tests"),
    ("gtpu-bench", False, suite_gtpu_bench, "(opt-in) Release-mode S1-U GTP-U throughput benchmark"),
]

FAST_SKIP = {"sys-webui-api", "sys-chaos", "gtpu-bench"}


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="One-click unified test & CI verification runner for mme-simulator."
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List all available test suites and exit.",
    )
    parser.add_argument(
        "--only",
        type=str,
        default="",
        help="Comma-separated list of suite names to run (overrides default set).",
    )
    parser.add_argument(
        "--skip",
        type=str,
        default="",
        help="Comma-separated list of suite names to skip.",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Quick PR mode: skips the two ~60s live multi-process system suites (sys-webui-api, sys-chaos).",
    )
    parser.add_argument(
        "--include-bench",
        action="store_true",
        help="Also run the release-mode S1-U GTP-U throughput benchmark (gtpu-bench).",
    )
    parser.add_argument(
        "--allow-missing-tshark",
        action="store_true",
        help="Mark tshark-verify as SKIP instead of FAIL if Wireshark tshark is not installed.",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="Stop immediately after the first failing suite.",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Stream underlying command stdout/stderr live instead of buffering.",
    )
    parser.add_argument(
        "--json-report",
        type=Path,
        default=None,
        help="Optional path to write a machine-readable JSON CI summary report.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    suite_map = {name: (default_on, fn, help_text) for name, default_on, fn, help_text in ALL_SUITES}

    if args.list:
        print("Available test suites (in execution order):")
        for name, default_on, _, help_text in ALL_SUITES:
            tag = "default" if default_on else "opt-in "
            print(f"  {name:<16} [{tag}]  {help_text}")
        return 0

    if args.only:
        selected = [s.strip() for s in args.only.split(",") if s.strip()]
        unknown = [s for s in selected if s not in suite_map]
        if unknown:
            print(f"ERROR: unknown suite(s) in --only: {', '.join(unknown)}", file=sys.stderr)
            return 2
    else:
        selected = [name for name, default_on, _, _ in ALL_SUITES if default_on]
        if args.include_bench and "gtpu-bench" not in selected:
            selected.append("gtpu-bench")
        if args.fast:
            selected = [name for name in selected if name not in FAST_SKIP]

    if args.skip:
        skip_set = {s.strip() for s in args.skip.split(",") if s.strip()}
        unknown = [s for s in skip_set if s not in suite_map]
        if unknown:
            print(f"ERROR: unknown suite(s) in --skip: {', '.join(unknown)}", file=sys.stderr)
            return 2
        selected = [name for name in selected if name not in skip_set]

    if not selected:
        print("ERROR: no suites selected to run.", file=sys.stderr)
        return 2

    print("=" * 84)
    print(f"mme-simulator Unified CI Runner | {len(selected)} suite(s): {', '.join(selected)}")
    print("=" * 84, flush=True)

    overall_t0 = time.monotonic()
    results: list[SuiteResult] = []
    for idx, name in enumerate(selected, start=1):
        _, fn, help_text = suite_map[name]
        print(f"[{idx}/{len(selected)}] Running {name:<15} - {help_text}", flush=True)
        res = fn(args)
        results.append(res)
        print(
            f"        -> [{res.status:<4}] {res.name} ({res.duration_sec:.2f}s)"
            + (f" | {res.detail}" if res.status != "PASS" else ""),
            flush=True,
        )
        if res.status == "FAIL":
            if res.stdout_tail:
                print("    --- stdout tail ---", flush=True)
                for line in res.stdout_tail.splitlines():
                    print(f"    | {line}", flush=True)
            if res.stderr_tail:
                print("    --- stderr tail ---", flush=True)
                for line in res.stderr_tail.splitlines():
                    print(f"    | {line}", flush=True)
            if args.fail_fast:
                break

    total_sec = time.monotonic() - overall_t0
    passed = sum(1 for r in results if r.status == "PASS")
    failed = sum(1 for r in results if r.status == "FAIL")
    skipped = sum(1 for r in results if r.status == "SKIP")

    print("\n" + "=" * 84)
    print("UNIFIED TEST SUMMARY")
    print("=" * 84)
    for r in results:
        print(f"  [{r.status:<4}] {r.name:<16} {r.duration_sec:6.2f}s  {r.description}")
    print("-" * 84)
    print(
        f"TOTAL: {len(results)} suites | PASS: {passed} | FAIL: {failed} | SKIP: {skipped} "
        f"| Elapsed: {total_sec:.2f}s"
    )
    print("=" * 84)

    if args.json_report is not None:
        args.json_report.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "overall": "PASS" if failed == 0 else "FAIL",
            "total_suites": len(results),
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "elapsed_sec": round(total_sec, 3),
            "suites": [dataclasses.asdict(r) for r in results],
        }
        args.json_report.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"JSON CI report written to: {args.json_report}")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Automatic per-test PCAPNG session management and failure artifact archival."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .mme_client import MmeClient
from .models import PcapSession, SignalingEvent
from .ue_controller.base import UeController


def sanitize_test_name(name: str) -> str:
    """Convert a pytest node ID or test name into a safe filesystem directory/file stem."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_.")
    return cleaned or "unnamed_test"


@dataclass
class CollectedArtifacts:
    """Summary of artifacts saved to disk during test teardown."""

    test_name: str
    artifact_dir: Optional[Path] = None
    pcap_path: Optional[Path] = None
    events_path: Optional[Path] = None
    ue_snapshot_path: Optional[Path] = None
    tshark_report_path: Optional[Path] = None
    tshark_malformed_count: Optional[int] = None
    errors: list[str] = field(default_factory=list)


class ArtifactCollector:
    """Manages per-test PCAPNG recording and failure archival (PCAP + events + UE snapshot)."""

    def __init__(
        self,
        mme: MmeClient,
        *,
        reports_dir: str | Path = "autotest/reports",
        gtpu_pcap_mode: Optional[str] = "control_only",
        run_tshark_check: bool = True,
    ) -> None:
        self.mme = mme
        self.reports_dir = Path(reports_dir)
        self.gtpu_pcap_mode = gtpu_pcap_mode
        self.run_tshark_check = run_tshark_check

    def start_session(self, test_name: str) -> Optional[PcapSession]:
        """Start a named PCAPNG session on the MME for `test_name`."""
        stem = sanitize_test_name(test_name)
        return self.mme.start_pcap_session(name=f"{stem}.pcapng", gtpu_mode=self.gtpu_pcap_mode)

    def stop_and_collect(
        self,
        test_name: str,
        session: Optional[PcapSession],
        *,
        failed: bool,
        always_collect: bool = False,
        events: Optional[list[SignalingEvent]] = None,
        ue: Optional[UeController] = None,
    ) -> CollectedArtifacts:
        """Stop the active PCAPNG session and archive diagnostic files if the test failed."""
        result = CollectedArtifacts(test_name=test_name)

        if session is not None:
            try:
                self.mme.stop_pcap_session(session.session_id)
            except Exception as exc:
                result.errors.append(f"stop_pcap_session failed: {exc}")

        if not failed and not always_collect:
            return result

        stem = sanitize_test_name(test_name)
        artifact_dir = self.reports_dir / stem
        artifact_dir.mkdir(parents=True, exist_ok=True)
        result.artifact_dir = artifact_dir

        # 1. Download PCAPNG file
        if session is not None:
            pcap_dest = artifact_dir / f"{stem}.pcapng"
            try:
                self.mme.download_pcap(session.session_id, pcap_dest)
                result.pcap_path = pcap_dest
                self._attach_allure_file(pcap_dest, "PCAPNG Capture")
            except Exception as exc:
                result.errors.append(f"download_pcap failed: {exc}")

        # 2. Save captured signaling events JSON
        captured = events if events is not None else self.mme.recorded_events()
        events_dest = artifact_dir / "signaling_events.json"
        try:
            serialized = [ev.model_dump(mode="json") for ev in captured]
            events_dest.write_text(json.dumps(serialized, indent=2), encoding="utf-8")
            result.events_path = events_dest
            self._attach_allure_file(events_dest, "Signaling Events JSON")
        except Exception as exc:
            result.errors.append(f"save signaling_events.json failed: {exc}")

        # 3. Save UE radio snapshot JSON
        if ue is not None:
            snapshot_dest = artifact_dir / "ue_radio_snapshot.json"
            try:
                snapshot = ue.get_radio_snapshot()
                snapshot_dest.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
                result.ue_snapshot_path = snapshot_dest
                self._attach_allure_file(snapshot_dest, "UE Radio Snapshot")
            except Exception as exc:
                result.errors.append(f"get_radio_snapshot failed: {exc}")

        # 4. Optional quick tshark malformed-packet check if tshark is installed
        if self.run_tshark_check and result.pcap_path is not None and result.pcap_path.exists():
            tshark_report = self._run_tshark_malformed_check(result.pcap_path, artifact_dir)
            if tshark_report is not None:
                result.tshark_report_path = tshark_report["report_path"]
                result.tshark_malformed_count = tshark_report["malformed_count"]

        return result

    @staticmethod
    def _run_tshark_malformed_check(
        pcap_path: Path,
        artifact_dir: Path,
    ) -> Optional[dict[str, Any]]:
        tshark_bin = shutil.which("tshark")
        if not tshark_bin:
            return None
        try:
            proc = subprocess.run(
                [tshark_bin, "-r", str(pcap_path), "-Y", "_ws.malformed"],
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
            malformed_lines = [line for line in proc.stdout.splitlines() if line.strip()]
            report_payload = {
                "tshark_bin": tshark_bin,
                "returncode": proc.returncode,
                "malformed_count": len(malformed_lines),
                "malformed_packets": malformed_lines,
                "stderr": proc.stderr.strip(),
            }
            report_path = artifact_dir / "tshark_check.json"
            report_path.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
            return {"report_path": report_path, "malformed_count": len(malformed_lines)}
        except Exception:
            return None

    @staticmethod
    def _attach_allure_file(path: Path, name: str) -> None:
        try:
            import allure  # type: ignore[import-untyped]
        except ImportError:
            return
        try:
            allure.attach.file(str(path), name=name)
        except Exception:
            pass

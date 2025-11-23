import tempfile
from pathlib import Path

from ingest.repo_scanner import scan_repository
from report.builder import ReportBuilder


def test_scan_repository_handles_empty_dir():
    with tempfile.TemporaryDirectory() as tmp:
        resources = scan_repository(tmp)
        assert isinstance(resources, list)
        assert resources == []


def test_report_builder_writes_markdown():
    with tempfile.TemporaryDirectory() as tmp:
        builder = ReportBuilder(template_dir=str(Path(__file__).resolve().parents[1] / "src" / "report" / "templates"))
        path = builder.build_markdown("tmp", [], str(Path(tmp) / "report.md"))
        assert Path(path).exists()

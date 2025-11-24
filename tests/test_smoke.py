import tempfile
from pathlib import Path

from ingest.models import AuditIssue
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


def test_report_builder_includes_severity_breakdown():
    with tempfile.TemporaryDirectory() as tmp:
        builder = ReportBuilder(template_dir=str(Path(__file__).resolve().parents[1] / "src" / "report" / "templates"))
        issues = [
            AuditIssue(
                title="t",
                description="d",
                recommendation="r",
                severity="high",
                category="docker",
                path="Dockerfile",
            )
        ]
        path = builder.build_markdown("tmp", issues, str(Path(tmp) / "report.md"))
        text = Path(path).read_text(encoding="utf-8")
        assert "Severity Breakdown" in text
        assert "High" in text

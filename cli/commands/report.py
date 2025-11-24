from typing import List, Optional

import typer
from rich import print

from audit import cicd_audit, docker_audit, k8s_audit, tf_audit, secret_scan
from ingest.models import AuditIssue
from ingest.repo_scanner import scan_repository
from ingest.severity import filter_by_min_severity, sort_by_severity
from report.builder import write_report


app = typer.Typer(help="Generate markdown/PDF audit reports.")


def _run_audits(target: str) -> List[AuditIssue]:
    resources = scan_repository(target)
    issues: List[AuditIssue] = []
    issues.extend(docker_audit.audit(resources))
    issues.extend(k8s_audit.audit(resources))
    issues.extend(tf_audit.audit(resources))
    issues.extend(cicd_audit.audit(resources))
    issues.extend(secret_scan.scan(target))
    return issues


def _filter_issues(issues: List[AuditIssue], min_severity: Optional[str]) -> List[AuditIssue]:
    try:
        filtered = filter_by_min_severity(issues, min_severity)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    return sort_by_severity(filtered)


@app.callback(invoke_without_command=True)
def report_cmd(
    target: str = typer.Argument(..., help="Path to repository"),
    output_dir: str = typer.Option("report", help="Directory for reports"),
    pdf: bool = typer.Option(False, help="Also generate PDF"),
    min_severity: str = typer.Option(None, "--min-severity", help="Only include issues at or above this severity (low|medium|high|critical)"),
) -> None:
    issues = _filter_issues(_run_audits(target), min_severity)
    result = write_report(target, issues, output_dir, generate_pdf=pdf)
    print(f"[green]Markdown report written to {result['markdown']}[/green]")
    if pdf and result.get("pdf"):
        print(f"[green]PDF report written to {result['pdf']}[/green]")

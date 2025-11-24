import json
from pathlib import Path
from typing import List, Optional

import typer
from rich import print

from audit import cicd_audit, docker_audit, k8s_audit, tf_audit, secret_scan
from ingest.repo_scanner import AuditIssue, scan_repository
from ingest.severity import filter_by_min_severity, sort_by_severity


app = typer.Typer(help="Export audit results as JSON for integrations.")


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
def export_cmd(
    target: str = typer.Argument(..., help="Path to repository"),
    output: str = typer.Option("report/findings.json", help="Output JSON path"),
    min_severity: str = typer.Option(None, "--min-severity", help="Only include issues at or above this severity (low|medium|high|critical)"),
) -> None:
    issues = _filter_issues(_run_audits(target), min_severity)
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", encoding="utf-8") as handle:
        json.dump([issue.__dict__ for issue in issues], handle, indent=2)
    print(f"[green]Exported {len(issues)} findings to {output}[/green]")

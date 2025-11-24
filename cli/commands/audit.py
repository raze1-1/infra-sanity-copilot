import json
from pathlib import Path
from typing import List, Optional

import typer
from rich import print
from rich.table import Table

from audit import cicd_audit, docker_audit, k8s_audit, tf_audit, secret_scan
from ingest.repo_scanner import AuditIssue, scan_repository
from ingest.severity import filter_by_min_severity, sort_by_severity


app = typer.Typer(help="Run audits across supported stacks.")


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
def audit_cmd(
    target: str = typer.Argument(..., help="Path to repository to audit"),
    export_json: str = typer.Option(None, help="Optional path to save findings as JSON"),
    min_severity: str = typer.Option(None, "--min-severity", help="Only include issues at or above this severity (low|medium|high|critical)"),
) -> None:
    """Run audits and print a table of findings."""
    issues = _filter_issues(_run_audits(target), min_severity)
    if export_json:
        Path(export_json).parent.mkdir(parents=True, exist_ok=True)
        with open(export_json, "w", encoding="utf-8") as handle:
            json.dump([issue.__dict__ for issue in issues], handle, indent=2)
        print(f"[green]Saved findings to {export_json}[/green]")
    table = Table(title="Infra Sanity Findings")
    table.add_column("Severity")
    table.add_column("Category")
    table.add_column("Path")
    table.add_column("Title")
    for issue in issues:
        table.add_row(issue.severity, issue.category, issue.path, issue.title)
    print(table)


def run(target: str) -> List[AuditIssue]:
    return _run_audits(target)

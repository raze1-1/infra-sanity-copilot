import json
from pathlib import Path
from typing import List

import typer
from rich import print
from rich.table import Table

from audit import cicd_audit, docker_audit, k8s_audit, tf_audit, secret_scan
from ingest.repo_scanner import AuditIssue, scan_repository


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


@app.callback(invoke_without_command=True)
def audit_cmd(target: str = typer.Argument(..., help="Path to repository to audit"), export_json: str = typer.Option(None, help="Optional path to save findings as JSON")) -> None:
    """Run audits and print a table of findings."""
    issues = _run_audits(target)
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

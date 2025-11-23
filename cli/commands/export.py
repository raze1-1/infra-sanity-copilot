import json
from pathlib import Path
from typing import List

import typer
from rich import print

from audit import cicd_audit, docker_audit, k8s_audit, tf_audit, secret_scan
from ingest.repo_scanner import AuditIssue, scan_repository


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


@app.callback(invoke_without_command=True)
def export_cmd(target: str = typer.Argument(..., help="Path to repository"), output: str = typer.Option("report/findings.json", help="Output JSON path")) -> None:
    issues = _run_audits(target)
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", encoding="utf-8") as handle:
        json.dump([issue.__dict__ for issue in issues], handle, indent=2)
    print(f"[green]Exported {len(issues)} findings to {output}[/green]")

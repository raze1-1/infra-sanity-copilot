from pathlib import Path
from typing import List

import typer
from rich import print

from audit import cicd_audit, docker_audit, k8s_audit, tf_audit, secret_scan
from fixes import cicd_fix, docker_fix, k8s_fix, tf_fix
from ingest.repo_scanner import AuditIssue, scan_repository


app = typer.Typer(help="Generate remediation patches for detected issues.")


def _run_audits(target: str) -> List[AuditIssue]:
    resources = scan_repository(target)
    issues: List[AuditIssue] = []
    issues.extend(docker_audit.audit(resources))
    issues.extend(k8s_audit.audit(resources))
    issues.extend(tf_audit.audit(resources))
    issues.extend(cicd_audit.audit(resources))
    issues.extend(secret_scan.scan(target))
    return resources, issues


@app.callback(invoke_without_command=True)
def apply_cmd(target: str = typer.Argument(..., help="Path to repository to fix"), patch_dir: str = typer.Option("fixes", help="Directory to write patch files")) -> None:
    resources, issues = _run_audits(target)
    Path(patch_dir).mkdir(parents=True, exist_ok=True)
    patches: List[str] = []
    patches.extend(docker_fix.generate(resources, issues, patch_dir))
    patches.extend(k8s_fix.generate(resources, issues, patch_dir))
    patches.extend(tf_fix.generate(resources, issues, patch_dir))
    patches.extend(cicd_fix.generate(resources, issues, patch_dir))
    if patches:
        print(f"[green]Generated {len(patches)} patch files in {patch_dir}[/green]")
    else:
        print("[yellow]No patches generated; repository looks healthy or unsupported issues found.[/yellow]")

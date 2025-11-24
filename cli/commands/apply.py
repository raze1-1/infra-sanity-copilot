from pathlib import Path
from typing import List, Optional, Tuple

import typer
from rich import print

from audit import cicd_audit, docker_audit, k8s_audit, tf_audit, secret_scan
from fixes import cicd_fix, docker_fix, k8s_fix, tf_fix
from ingest.repo_scanner import AuditIssue, DetectedResource, scan_repository
from ingest.severity import filter_by_min_severity, sort_by_severity


app = typer.Typer(help="Generate remediation patches for detected issues.")


def _run_audits(target: str) -> Tuple[List[DetectedResource], List[AuditIssue]]:
    resources = scan_repository(target)
    issues: List[AuditIssue] = []
    issues.extend(docker_audit.audit(resources))
    issues.extend(k8s_audit.audit(resources))
    issues.extend(tf_audit.audit(resources))
    issues.extend(cicd_audit.audit(resources))
    issues.extend(secret_scan.scan(target))
    return resources, issues


def _filter_issues(issues: List[AuditIssue], min_severity: Optional[str]) -> List[AuditIssue]:
    try:
        filtered = filter_by_min_severity(issues, min_severity)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    return sort_by_severity(filtered)


@app.callback(invoke_without_command=True)
def apply_cmd(
    target: str = typer.Argument(..., help="Path to repository to fix"),
    patch_dir: str = typer.Option("fixes", help="Directory to write patch files"),
    apply_changes: bool = typer.Option(False, "--apply", help="Apply fixes directly to files in addition to writing patches"),
    min_severity: str = typer.Option(None, "--min-severity", help="Only include issues at or above this severity (low|medium|high|critical)"),
) -> None:
    resources, issues = _run_audits(target)
    issues = _filter_issues(issues, min_severity)
    Path(patch_dir).mkdir(parents=True, exist_ok=True)
    patches: List[str] = []
    patches.extend(docker_fix.generate(resources, issues, patch_dir, apply_changes=apply_changes))
    patches.extend(k8s_fix.generate(resources, issues, patch_dir, apply_changes=apply_changes))
    patches.extend(tf_fix.generate(resources, issues, patch_dir, apply_changes=apply_changes))
    patches.extend(cicd_fix.generate(resources, issues, patch_dir, apply_changes=apply_changes))
    if patches:
        action = "Generated and applied" if apply_changes else "Generated"
        print(f"[green]{action} {len(patches)} patch files in {patch_dir}[/green]")
    else:
        print("[yellow]No patches generated; repository looks healthy or unsupported issues found.[/yellow]")

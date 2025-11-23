import typer
from rich import print

from audit import cicd_audit, docker_audit, k8s_audit, tf_audit, secret_scan
from ingest.models import AuditIssue
from ingest.repo_scanner import scan_repository
from report.builder import write_report


app = typer.Typer(help="Generate markdown/PDF audit reports.")


def _run_audits(target: str) -> list[AuditIssue]:
    resources = scan_repository(target)
    issues: list[AuditIssue] = []
    issues.extend(docker_audit.audit(resources))
    issues.extend(k8s_audit.audit(resources))
    issues.extend(tf_audit.audit(resources))
    issues.extend(cicd_audit.audit(resources))
    issues.extend(secret_scan.scan(target))
    return issues


@app.callback(invoke_without_command=True)
def report_cmd(
    target: str = typer.Argument(..., help="Path to repository"),
    output_dir: str = typer.Option("report", help="Directory for reports"),
    pdf: bool = typer.Option(False, help="Also generate PDF"),
) -> None:
    issues = _run_audits(target)
    result = write_report(target, issues, output_dir, generate_pdf=pdf)
    print(f"[green]Markdown report written to {result['markdown']}[/green]")
    if pdf and result.get("pdf"):
        print(f"[green]PDF report written to {result['pdf']}[/green]")

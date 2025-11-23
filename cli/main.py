import sys
from pathlib import Path

import typer
from rich import print

# Add project src to path for editable runs without install
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from cli.commands import audit as audit_cmd  # noqa: E402
from cli.commands import apply as apply_cmd  # noqa: E402
from cli.commands import export as export_cmd  # noqa: E402
from cli.commands import report as report_cmd  # noqa: E402

app = typer.Typer(help="Infra Sanity Copilot CLI")

app.command("audit")(audit_cmd.audit_cmd)
app.command("apply-fixes")(apply_cmd.apply_cmd)
app.command("report")(report_cmd.report_cmd)
app.command("export")(export_cmd.export_cmd)


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        print("[green]Infra Sanity Copilot[/green] - run with --help for commands.")
        typer.echo(ctx.get_help())


if __name__ == "__main__":
    app()

# Infra Sanity Copilot

Infra Sanity Copilot is a DevOps audit CLI that scans repositories for Docker, Kubernetes, Terraform, and CI/CD configurations. It highlights security and best-practice gaps, suggests automated fixes, and produces markdown/PDF reports with diffs.

## Features
- Repo scanner detects Dockerfiles, k8s manifests, Terraform configs, and CI/CD pipelines.
- Heuristic audits for security, supply-chain hardening, and reliability.
- Auto-generated patch files to remediate common issues.
- Markdown and PDF report builder with embedded diffs.
- CLI commands for auditing, applying fixes, generating reports, and exporting summaries.
- Severity-aware filtering for focused runs and severity breakdowns in reports.

## Quickstart (uv-based)
```bash
# install uv (https://docs.astral.sh/uv/)
curl -Ls https://astral.sh/uv/install.sh | sh
export PATH=\"$HOME/.local/bin:$PATH\"

cd infra-sanity-copilot
UV_PROJECT_ENVIRONMENT=.venv uv pip install -e .
UV_PROJECT_ENVIRONMENT=.venv uv run infra-sanity audit /path/to/repo --min-severity high
UV_PROJECT_ENVIRONMENT=.venv uv run infra-sanity report /path/to/repo --output report/report.md --pdf --min-severity medium
UV_PROJECT_ENVIRONMENT=.venv uv run infra-sanity apply-fixes /path/to/repo --patches fixes --min-severity medium
```

## CLI Commands
- `audit`: Run audits across supported stacks and emit findings.
- `apply-fixes`: Generate or apply patches for detected issues.
- `report`: Build a markdown report; optionally export to PDF.
- `export`: Dump structured JSON for integration.

## Development
- Python 3.9+
- Install dependencies via `pip install -r requirements.txt`.
- Tests can be run with `pytest` (tests are scaffolded for extension).

## Safety Notes
- The tool reads repository contents and writes reports/patches locally.
- No network calls are made during audits unless detectors are extended to do so.

## Roadmap
- Extend detectors for cloud IAM baselines.
- Add SARIF export and GitHub PR comment formatter.
- Enrich remediation playbooks with infrastructure-as-code frameworks.

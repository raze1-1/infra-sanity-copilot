import difflib
from pathlib import Path
from typing import Dict, List

from ingest.models import AuditIssue, DetectedResource


def generate(resources: List[DetectedResource], issues: List[AuditIssue], patch_dir: str) -> List[str]:
    patch_paths: List[str] = []
    relevant = [i for i in issues if i.category == "docker"]
    for issue in relevant:
        target = Path(issue.path)
        if not target.exists():
            continue
        original = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        updated = list(original)
        if "non-root user" in issue.title.lower() and not _has_user(original):
            updated.append("")
            updated.append("RUN useradd -ms /bin/bash app && chown -R app /app")
            updated.append("USER app")
        if "pinned to latest" in issue.title.lower():
            updated = [line.replace(":latest", ":stable") for line in updated]
        if "healthcheck" in issue.title.lower() and not _has_healthcheck(original):
            updated.append("")
            updated.append("HEALTHCHECK --interval=30s --timeout=5s CMD pg_isready || exit 1")
        if "apt cache" in issue.title.lower():
            updated = [
                line + " && rm -rf /var/lib/apt/lists/*" if "apt-get install" in line and "rm -rf" not in line else line
                for line in updated
            ]
        if original == updated:
            continue
        diff = "\n".join(difflib.unified_diff(original, updated, fromfile=str(target), tofile=str(target)))
        patch_path = _write_patch(diff, patch_dir, target.name + ".patch")
        issue.patch_file = patch_path
        issue.diff = diff
        patch_paths.append(patch_path)
    return patch_paths


def _has_user(lines: List[str]) -> bool:
    return any(line.strip().lower().startswith("user") for line in lines)


def _has_healthcheck(lines: List[str]) -> bool:
    return any(line.strip().lower().startswith("healthcheck") for line in lines)


def _write_patch(diff: str, patch_dir: str, filename: str) -> str:
    Path(patch_dir).mkdir(parents=True, exist_ok=True)
    patch_path = Path(patch_dir) / filename
    patch_path.write_text(diff, encoding="utf-8")
    return str(patch_path)

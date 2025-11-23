import difflib
from pathlib import Path
from typing import List

from ingest.models import AuditIssue, DetectedResource


def generate(resources: List[DetectedResource], issues: List[AuditIssue], patch_dir: str) -> List[str]:
    patches: List[str] = []
    for issue in [i for i in issues if i.category == "terraform"]:
        target = Path(issue.path)
        if not target.exists():
            continue
        original = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        updated = list(original)
        if "security group open" in issue.title.lower():
            updated = [line.replace("0.0.0.0/0", "10.0.0.0/16") for line in updated]
        if "potential secret" in issue.title.lower():
            updated.append('# TODO: Move secrets to variables with sensitive = true and remote secret manager')
        if "local state" in issue.title.lower() and "backend \"s3\"" not in "\n".join(updated).lower():
            updated.append('backend "s3" {}')
        if "version not pinned" in issue.title.lower() and not any("required_version" in line for line in updated):
            updated.insert(0, 'terraform {\n  required_version = ">= 1.5.0"\n}\n')
        if original == updated:
            continue
        diff = "\n".join(difflib.unified_diff(original, updated, fromfile=str(target), tofile=str(target)))
        patch_path = _write_patch(diff, patch_dir, target.name + ".patch")
        issue.patch_file = patch_path
        issue.diff = diff
        patches.append(patch_path)
    return patches


def _write_patch(diff: str, patch_dir: str, filename: str) -> str:
    Path(patch_dir).mkdir(parents=True, exist_ok=True)
    patch_path = Path(patch_dir) / filename
    patch_path.write_text(diff, encoding="utf-8")
    return str(patch_path)

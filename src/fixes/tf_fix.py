import difflib
import re
from pathlib import Path
from typing import Dict, List, Set, Tuple

from ingest.models import AuditIssue, DetectedResource


def generate(resources: List[DetectedResource], issues: List[AuditIssue], patch_dir: str, apply_changes: bool = False) -> List[str]:
    """Generate patches for Terraform findings with safer defaults."""
    patches: List[str] = []
    issues_by_path: Dict[str, List[AuditIssue]] = {}
    for issue in [i for i in issues if i.category == "terraform"]:
        issues_by_path.setdefault(issue.path, []).append(issue)

    for path, file_issues in issues_by_path.items():
        target = Path(path)
        if not target.exists():
            continue
        original_lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        updated = list(original_lines)
        changed = False

        checks: Set[str] = {issue.metadata.get("check", "") for issue in file_issues}
        if "open_sg" in checks:
            updated, was_changed = _restrict_cidrs(updated)
            changed = changed or was_changed
        if "secret" in checks:
            updated, was_changed = _move_secrets_to_vars(updated)
            changed = changed or was_changed
        if "local_backend" in checks:
            updated, was_changed = _ensure_remote_backend(updated)
            changed = changed or was_changed
        if "version" in checks:
            updated, was_changed = _ensure_required_version(updated)
            changed = changed or was_changed

        if not changed or original_lines == updated:
            continue

        diff = "\n".join(difflib.unified_diff(original_lines, updated, fromfile=str(target), tofile=str(target)))
        patch_path = _write_patch(diff, patch_dir, target.name + ".patch")
        if apply_changes:
            target.write_text("\n".join(updated) + "\n", encoding="utf-8")
        for issue in file_issues:
            issue.patch_file = patch_path
            issue.diff = diff
        patches.append(patch_path)
    return patches


def _restrict_cidrs(lines: List[str]) -> Tuple[List[str], bool]:
    updated = []
    changed = False
    for line in lines:
        if "0.0.0.0/0" in line:
            new_line = line.replace("0.0.0.0/0", "10.0.0.0/24")
            if "# TODO: tighten cidrs" not in new_line:
                new_line = new_line + "  # TODO: tighten cidrs"
            updated.append(new_line)
            changed = True
        else:
            updated.append(line)
    return updated, changed


def _move_secrets_to_vars(lines: List[str]) -> Tuple[List[str], bool]:
    updated = []
    changed = False
    variable_blocks: List[str] = []
    seen_vars: Set[str] = set()
    secret_pattern = re.compile(r'(?P<key>\w*(password|token|secret|key)\w*)\s*=\s*"(?P<value>[^"]+)"')
    for line in lines:
        match = secret_pattern.search(line)
        if match:
            key = match.group("key")
            var_name = key.lower()
            updated.append(f'{key} = var.{var_name}')
            if var_name not in seen_vars:
                variable_blocks.extend(
                    [
                        "",
                        f'variable "{var_name}" {{',
                        "  type = string",
                        "  sensitive = true",
                        "}",
                    ]
                )
                seen_vars.add(var_name)
            changed = True
        else:
            updated.append(line)
    if variable_blocks:
        updated.extend(variable_blocks)
    return updated, changed


def _ensure_remote_backend(lines: List[str]) -> Tuple[List[str], bool]:
    text = "\n".join(lines).lower()
    if "backend \"s3\"" in text:
        return lines, False
    block = [
        "",
        "terraform {",
        "  backend \"s3\" {",
        "    bucket = \"CHANGEME-state-bucket\"",
        "    key    = \"project/terraform.tfstate\"",
        "    region = \"us-east-1\"",
        "    dynamodb_table = \"CHANGEME-state-lock\"",
        "    encrypt = true",
        "  }",
        "}",
    ]
    return lines + block, True


def _ensure_required_version(lines: List[str]) -> Tuple[List[str], bool]:
    if any("required_version" in line for line in lines):
        return lines, False
    updated = list(lines)
    try:
        idx = next(i for i, line in enumerate(updated) if line.strip().startswith("terraform"))
        updated.insert(idx + 1, '  required_version = ">= 1.5.0"')
    except StopIteration:
        updated = ['terraform {', '  required_version = ">= 1.5.0"', "}", ""] + updated
    return updated, True


def _write_patch(diff: str, patch_dir: str, filename: str) -> str:
    Path(patch_dir).mkdir(parents=True, exist_ok=True)
    patch_path = Path(patch_dir) / filename
    patch_path.write_text(diff, encoding="utf-8")
    return str(patch_path)

import difflib
from pathlib import Path
from typing import Dict, List, Tuple

from ingest.models import AuditIssue, DetectedResource


def generate(resources: List[DetectedResource], issues: List[AuditIssue], patch_dir: str, apply_changes: bool = False) -> List[str]:
    """Generate patches for Docker issues; optionally apply them in-place."""
    patch_paths: List[str] = []
    issues_by_path: Dict[str, List[AuditIssue]] = {}
    for issue in [i for i in issues if i.category == "docker"]:
        issues_by_path.setdefault(issue.path, []).append(issue)

    for path, file_issues in issues_by_path.items():
        target = Path(path)
        if not target.exists():
            continue
        original = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        updated = list(original)
        changed = False

        if any(i.metadata.get("check") == "user" for i in file_issues):
            updated, was_changed = _ensure_nonroot_user(updated)
            changed = changed or was_changed

        if any(i.metadata.get("check") == "apt_cache" for i in file_issues):
            updated, was_changed = _fix_apt_cache(updated)
            changed = changed or was_changed

        if any(i.metadata.get("check") == "healthcheck" for i in file_issues):
            updated, was_changed = _ensure_healthcheck(updated)
            changed = changed or was_changed

        if not changed or original == updated:
            continue

        diff = "\n".join(difflib.unified_diff(original, updated, fromfile=str(target), tofile=str(target)))
        patch_path = _write_patch(diff, patch_dir, target.name + ".patch")
        if apply_changes:
            target.write_text("\n".join(updated) + "\n", encoding="utf-8")
        for issue in file_issues:
            issue.patch_file = patch_path
            issue.diff = diff
        patch_paths.append(patch_path)
    return patch_paths


def _ensure_nonroot_user(lines: List[str]) -> Tuple[List[str], bool]:
    if any(line.strip().lower().startswith("user") and not line.strip().lower().startswith("user root") for line in lines):
        return lines, False
    insert_idx = _find_last_instruction_index(lines, {"cmd", "entrypoint"})
    block = ["", "RUN addgroup --system app && adduser --system --ingroup app app", "USER app"]
    updated = list(lines)
    updated[insert_idx:insert_idx] = block
    return updated, True


def _fix_apt_cache(lines: List[str]) -> Tuple[List[str], bool]:
    updated = []
    changed = False
    for line in lines:
        if "apt-get install" in line and "rm -rf /var/lib/apt/lists" not in line:
            updated.append(line + " && rm -rf /var/lib/apt/lists/*")
            changed = True
        else:
            updated.append(line)
    return updated, changed


def _ensure_healthcheck(lines: List[str]) -> Tuple[List[str], bool]:
    if any(line.strip().lower().startswith("healthcheck") for line in lines):
        return lines, False
    port = _first_exposed_port(lines) or 8080
    body = None
    if "curl" in " ".join(lines):
        body = f"HEALTHCHECK --interval=30s --timeout=5s CMD curl -f http://localhost:{port}/health || exit 1"
    elif "wget" in " ".join(lines):
        body = f"HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://localhost:{port}/health || exit 1"
    if not body:
        return lines, False
    updated = list(lines) + ["", body]
    return updated, True


def _first_exposed_port(lines: List[str]) -> int:
    for line in lines:
        if line.strip().lower().startswith("expose"):
            parts = line.split()
            for part in parts[1:]:
                try:
                    return int(part.split("/")[0])
                except ValueError:
                    continue
    return 0


def _find_last_instruction_index(lines: List[str], names: set) -> int:
    for idx in range(len(lines) - 1, -1, -1):
        token = lines[idx].strip().split(maxsplit=1)
        if not token:
            continue
        if token[0].lower() in names:
            return idx
    return len(lines)


def _write_patch(diff: str, patch_dir: str, filename: str) -> str:
    Path(patch_dir).mkdir(parents=True, exist_ok=True)
    patch_path = Path(patch_dir) / filename
    patch_path.write_text(diff, encoding="utf-8")
    return str(patch_path)

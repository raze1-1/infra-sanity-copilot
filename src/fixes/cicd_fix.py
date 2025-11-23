import difflib
from pathlib import Path
from typing import List

from ingest.models import AuditIssue, DetectedResource


def generate(resources: List[DetectedResource], issues: List[AuditIssue], patch_dir: str) -> List[str]:
    patches: List[str] = []
    for issue in [i for i in issues if i.category == "cicd"]:
        target = Path(issue.path)
        if not target.exists():
            continue
        original = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        updated = list(original)
        if "pr context" in issue.title.lower() and not any("pull_request" in line for line in original):
            updated.insert(0, "on:\n  pull_request:\n    branches:\n      - main\n")
        if "cache not configured" in issue.title.lower() and not any("cache" in line.lower() for line in original):
            updated.append("    - name: Cache dependencies")
            updated.append("      uses: actions/cache@v4")
            updated.append("      with:")
            updated.append("        path: ~/.cache/pip")
            updated.append("        key: ${{ runner.os }}-pip-${{ hashFiles('**/requirements.txt') }}")
        if "secrets management missing" in issue.title.lower():
            updated.append("    - name: Inject secrets")
            updated.append("      env:")
            updated.append("        API_TOKEN: ${{ secrets.API_TOKEN }}")
            updated.append("      run: echo \"Secrets injected via CI provider\"")
        if "artifact retention" in issue.title.lower():
            updated.append("    - name: Upload artifacts")
            updated.append("      uses: actions/upload-artifact@v4")
            updated.append("      with:")
            updated.append("        name: build-logs")
            updated.append("        path: ./build")
            updated.append("        retention-days: 7")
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

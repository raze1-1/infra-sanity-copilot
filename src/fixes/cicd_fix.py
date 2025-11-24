import difflib
from pathlib import Path
from typing import Dict, List

import yaml

from ingest.models import AuditIssue, DetectedResource


def generate(resources: List[DetectedResource], issues: List[AuditIssue], patch_dir: str, apply_changes: bool = False) -> List[str]:
    """Generate patches for CI/CD findings; focuses on GitHub Actions."""
    patches: List[str] = []
    issues_by_path: Dict[str, List[AuditIssue]] = {}
    for issue in [i for i in issues if i.category == "cicd"]:
        issues_by_path.setdefault(issue.path, []).append(issue)

    for path, file_issues in issues_by_path.items():
        target = Path(path)
        if not target.exists():
            continue
        workflow = _load_workflow(target)
        if workflow is None:
            continue
        original_lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        changed = False

        checks = {issue.metadata.get("check") for issue in file_issues}

        if "pr_trigger" in checks:
            if workflow.get("on") is None:
                workflow["on"] = {"pull_request": {"branches": ["main"]}}
                changed = True
            elif isinstance(workflow["on"], dict) and "pull_request" not in workflow["on"]:
                workflow["on"]["pull_request"] = {"branches": ["main"]}
                changed = True
            elif isinstance(workflow["on"], list) and "pull_request" not in workflow["on"]:
                workflow["on"].append("pull_request")
                changed = True

        if "permissions" in checks and "permissions" not in workflow:
            workflow["permissions"] = {"contents": "read", "pull-requests": "write"}
            changed = True

        jobs = workflow.get("jobs") or {}
        for job_name, job in jobs.items():
            steps = job.get("steps") or []
            if "cache" in checks and not any(_uses_cache(step) for step in steps):
                steps.insert(
                    0,
                    {
                        "name": "Cache dependencies",
                        "uses": "actions/cache@v4",
                        "with": {
                            "path": "~/.cache/pip",
                            "key": "${{ runner.os }}-pip-${{ hashFiles('**/requirements*.txt') }}",
                        },
                    },
                )
                changed = True
            if "artifacts" in checks and not any(_uploads_artifact(step) for step in steps):
                steps.append(
                    {
                        "name": "Upload artifacts",
                        "uses": "actions/upload-artifact@v4",
                        "with": {"name": f"{job_name}-artifacts", "path": "./build", "retention-days": 7},
                    }
                )
                changed = True
            if "secrets" in checks:
                offenders = []
                for step in steps:
                    offenders.extend(_plaintext_secret_env(step))
                for key in offenders:
                    for step in steps:
                        env = step.get("env") or {}
                        if key in env and "secrets." not in str(env[key]):
                            env[key] = f"${{{{ secrets.{key} }}}}"
                            step["env"] = env
                            changed = True
            job["steps"] = steps
            jobs[job_name] = job
        workflow["jobs"] = jobs

        if not changed:
            continue

        updated_text = yaml.safe_dump(workflow, sort_keys=False)
        updated_lines = updated_text.splitlines()
        diff = "\n".join(difflib.unified_diff(original_lines, updated_lines, fromfile=str(target), tofile=str(target)))
        patch_path = _write_patch(diff, patch_dir, target.name + ".patch")
        if apply_changes:
            target.write_text(updated_text, encoding="utf-8")
        for issue in file_issues:
            issue.patch_file = patch_path
            issue.diff = diff
        patches.append(patch_path)
    return patches


def _load_workflow(path: Path) -> Dict:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8", errors="ignore")) or {}
    except Exception:
        return None


def _uses_cache(step: Dict) -> bool:
    return "actions/cache" in str(step.get("uses", "")).lower()


def _uploads_artifact(step: Dict) -> bool:
    return "upload-artifact" in str(step.get("uses", "")).lower()


def _plaintext_secret_env(step: Dict) -> List[str]:
    offenders: List[str] = []
    env = step.get("env") or {}
    for key, value in env.items():
        if not isinstance(value, str):
            continue
        key_upper = key.upper()
        if any(term in key_upper for term in ("TOKEN", "SECRET", "PASS")) and "secrets." not in value:
            offenders.append(key)
    return offenders


def _write_patch(diff: str, patch_dir: str, filename: str) -> str:
    Path(patch_dir).mkdir(parents=True, exist_ok=True)
    patch_path = Path(patch_dir) / filename
    patch_path.write_text(diff, encoding="utf-8")
    return str(patch_path)

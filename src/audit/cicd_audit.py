from typing import Any, Dict, List

import yaml

from ingest.models import AuditIssue, DetectedResource
from ingest.repo_scanner import load_file_snippet


def _load_yaml(path: str) -> Dict:
    text = load_file_snippet(path, max_lines=800) or ""
    try:
        data = yaml.safe_load(text)
        return data or {}
    except Exception:
        return {}


def _has_pr_trigger(on_block: Any) -> bool:
    if on_block is None:
        return False
    if isinstance(on_block, str):
        return on_block in {"pull_request", "pull_request_target"}
    if isinstance(on_block, list):
        return any(evt in {"pull_request", "pull_request_target"} for evt in on_block)
    if isinstance(on_block, dict):
        return any(key in {"pull_request", "pull_request_target"} for key in on_block.keys())
    return False


def _step_uses_cache(step: Dict) -> bool:
    uses = str(step.get("uses", "")).lower()
    return "actions/cache" in uses or step.get("cache")


def _step_uploads_artifact(step: Dict) -> bool:
    uses = str(step.get("uses", "")).lower()
    return "upload-artifact" in uses or "artifact" in str(step.get("name", "")).lower()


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


def audit(resources: List[DetectedResource]) -> List[AuditIssue]:
    issues: List[AuditIssue] = []
    for res in resources:
        if res.kind == "github-actions":
            workflow = _load_yaml(res.path)
            if not workflow:
                continue

            if not _has_pr_trigger(workflow.get("on")):
                issues.append(
                    AuditIssue(
                        title="CI pipeline lacks PR context",
                        description="Workflow does not trigger on pull_request; changes may skip validation.",
                        recommendation="Add pull_request (or pull_request_target) to the workflow triggers.",
                        severity="medium",
                        category="cicd",
                        path=res.path,
                        metadata={"check": "pr_trigger", "provider": "github"},
                    )
                )

            if "permissions" not in workflow:
                issues.append(
                    AuditIssue(
                        title="Workflow permissions not scoped",
                        description="GitHub token permissions are implicit and overly broad.",
                        recommendation="Define a `permissions:` block with least privilege.",
                        severity="medium",
                        category="cicd",
                        path=res.path,
                        metadata={"check": "permissions", "provider": "github"},
                    )
                )

            jobs = workflow.get("jobs") or {}
            for job_name, job_body in jobs.items():
                steps = job_body.get("steps") or []
                has_cache = any(_step_uses_cache(step) for step in steps)
                if not has_cache:
                    issues.append(
                        AuditIssue(
                            title="CI cache not configured",
                            description=f"Job '{job_name}' does not cache dependencies, slowing builds.",
                            recommendation="Add actions/cache (or runner-specific caching) for dependencies.",
                            severity="low",
                            category="cicd",
                            path=res.path,
                            metadata={"check": "cache", "provider": "github", "job": job_name},
                        )
                    )

                has_artifacts = any(_step_uploads_artifact(step) for step in steps)
                if not has_artifacts:
                    issues.append(
                        AuditIssue(
                            title="No artifact retention",
                            description=f"Job '{job_name}' does not upload build outputs/logs.",
                            recommendation="Upload artifacts (logs, packages, coverage) with retention policies.",
                            severity="medium",
                            category="cicd",
                            path=res.path,
                            metadata={"check": "artifacts", "provider": "github", "job": job_name},
                        )
                    )

                offenders: List[str] = []
                for step in steps:
                    offenders.extend(_plaintext_secret_env(step))
                if offenders:
                    issues.append(
                        AuditIssue(
                            title="Potential plaintext secret in workflow",
                            description=f"Job '{job_name}' exports secret-like env vars without GitHub secrets: {', '.join(offenders)}.",
                            recommendation="Source secrets from `${{ secrets.* }}` or vault integrations instead of inline values.",
                            severity="high",
                            category="cicd",
                            path=res.path,
                            metadata={"check": "secrets", "provider": "github", "job": job_name, "offenders": ",".join(offenders)},
                        )
                    )
            continue

        # Light fallback checks for non-GitHub providers
        if res.kind in {"gitlab-ci", "circleci", "azure-pipelines"}:
            lower = (load_file_snippet(res.path, max_lines=800) or "").lower()
            if "pull_request" not in lower and "merge_request" not in lower and "pr:" not in lower:
                issues.append(
                    AuditIssue(
                        title="CI pipeline lacks PR context",
                        description="Pipeline configuration does not appear to validate merge/pull requests.",
                        recommendation="Ensure pipelines run for merge/pull requests.",
                        severity="medium",
                        category="cicd",
                        path=res.path,
                        metadata={"check": "pr_trigger", "provider": res.kind},
                    )
                )
            if "cache" not in lower:
                issues.append(
                    AuditIssue(
                        title="CI cache not configured",
                        description="Pipelines do not configure dependency caching.",
                        recommendation="Add cache directives for dependencies.",
                        severity="low",
                        category="cicd",
                        path=res.path,
                        metadata={"check": "cache", "provider": res.kind},
                    )
                )
            if "artifact" not in lower:
                issues.append(
                    AuditIssue(
                        title="No artifact retention",
                        description="Pipelines are not uploading artifacts/logs for traceability.",
                        recommendation="Add artifact upload/retention for build outputs and logs.",
                        severity="medium",
                        category="cicd",
                        path=res.path,
                        metadata={"check": "artifacts", "provider": res.kind},
                    )
                )
    return issues

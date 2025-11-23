from pathlib import Path
from typing import List

from ingest.models import AuditIssue, DetectedResource
from ingest.repo_scanner import load_file_snippet


def audit(resources: List[DetectedResource]) -> List[AuditIssue]:
    issues: List[AuditIssue] = []
    for res in resources:
        if not res.kind.endswith(("actions", "gitlab-ci", "circleci", "azure-pipelines")):
            continue
        content = load_file_snippet(res.path, max_lines=400) or ""
        lower = content.lower()
        if "pull_request" not in lower and "merge_request" not in lower and "pr:" not in lower:
            issues.append(
                AuditIssue(
                    title="CI pipeline lacks PR context",
                    description="Pipelines may run only on default branch; missing PR triggers reduces coverage.",
                    recommendation="Ensure workflows trigger on pull/merge requests for validation.",
                    severity="medium",
                    category="cicd",
                    path=res.path,
                )
            )
        if "cache:" not in lower and "actions/cache" not in lower:
            issues.append(
                AuditIssue(
                    title="CI cache not configured",
                    description="No caching leads to slower builds and wasted resources.",
                    recommendation="Configure dependency caching (actions/cache, cache: for GitLab, save_cache for CircleCI).",
                    severity="low",
                    category="cicd",
                    path=res.path,
                )
            )
        if "secrets" not in lower and "vault" not in lower:
            issues.append(
                AuditIssue(
                    title="Secrets management missing",
                    description="Pipelines should pull secrets from managed stores instead of plaintext.",
                    recommendation="Reference secrets via GitHub/Azure secrets or Vault integrations.",
                    severity="high",
                    category="cicd",
                    path=res.path,
                )
            )
        if "artifact" not in lower and "artifacts" not in lower:
            issues.append(
                AuditIssue(
                    title="No artifact retention",
                    description="Build outputs are not archived for debugging or promotion.",
                    recommendation="Upload build artifacts (logs, images, packages) with retention policies.",
                    severity="medium",
                    category="cicd",
                    path=res.path,
                )
            )
    return issues

from pathlib import Path
from typing import List

from ingest.models import AuditIssue, DetectedResource
from ingest.repo_scanner import load_file_snippet


def audit(resources: List[DetectedResource]) -> List[AuditIssue]:
    issues: List[AuditIssue] = []
    for res in resources:
        if res.kind != "dockerfile":
            continue
        content = load_file_snippet(res.path, max_lines=400) or ""
        lower = content.lower()
        if "from" in lower and ":latest" in lower:
            issues.append(
                AuditIssue(
                    title="Docker base image pinned to latest",
                    description="Using the latest tag makes builds non-reproducible and risky.",
                    recommendation="Pin to a specific digest or versioned tag.",
                    severity="medium",
                    category="docker",
                    path=res.path,
                )
            )
        if "user " not in lower:
            issues.append(
                AuditIssue(
                    title="Dockerfile missing non-root user",
                    description="Containers should drop root privileges to limit blast radius.",
                    recommendation="Add a dedicated user and switch with `USER app`.",
                    severity="high",
                    category="docker",
                    path=res.path,
                )
            )
        if "apt-get install" in lower and "rm -rf /var/lib/apt/lists" not in lower:
            issues.append(
                AuditIssue(
                    title="APT cache not cleaned",
                    description="APT cache increases image size and may leak mirrors.",
                    recommendation="Clean package caches after install (rm -rf /var/lib/apt/lists/*).",
                    severity="low",
                    category="docker",
                    path=res.path,
                )
            )
        if "copy" in lower and ".ssh" in lower:
            issues.append(
                AuditIssue(
                    title="Sensitive SSH material copied into image",
                    description="Copying SSH keys into images risks credential leakage.",
                    recommendation="Use build secrets or ephemeral tokens; do not bake SSH directories.",
                    severity="critical",
                    category="docker",
                    path=res.path,
                )
            )
        if "healthcheck" not in lower:
            issues.append(
                AuditIssue(
                    title="No healthcheck defined",
                    description="Missing HEALTHCHECK prevents platforms from detecting unhealthy containers.",
                    recommendation="Add a HEALTHCHECK command with sensible intervals.",
                    severity="medium",
                    category="docker",
                    path=res.path,
                )
            )
    return issues

import re
from typing import List

from ingest.models import AuditIssue, DetectedResource
from ingest.repo_scanner import load_file_snippet


def audit(resources: List[DetectedResource]) -> List[AuditIssue]:
    issues: List[AuditIssue] = []
    for res in resources:
        if res.kind != "k8s":
            continue
        content = load_file_snippet(res.path, max_lines=500) or ""
        lower = content.lower()
        if "image:" in lower and ":latest" in lower:
            issues.append(
                AuditIssue(
                    title="Kubernetes image uses latest tag",
                    description="Images pinned to latest cause unpredictable rollouts.",
                    recommendation="Pin images to immutable digests or versioned tags.",
                    severity="medium",
                    category="kubernetes",
                    path=res.path,
                )
            )
        if "resources:" not in lower:
            issues.append(
                AuditIssue(
                    title="Resources not set",
                    description="Missing requests/limits can starve or overwhelm nodes.",
                    recommendation="Define cpu/memory requests and limits for each container.",
                    severity="high",
                    category="kubernetes",
                    path=res.path,
                )
            )
        if "livenessprobe" not in lower or "readinessprobe" not in lower:
            issues.append(
                AuditIssue(
                    title="Health probes missing",
                    description="Liveness/readiness probes are absent; Kubernetes cannot detect unhealthy pods.",
                    recommendation="Add both liveness and readiness probes.",
                    severity="medium",
                    category="kubernetes",
                    path=res.path,
                )
            )
        if "runasnonroot" not in lower and "runasuser" not in lower:
            issues.append(
                AuditIssue(
                    title="Pod runs as root",
                    description="SecurityContext does not enforce non-root execution.",
                    recommendation="Set securityContext.runAsNonRoot=true and specify a non-root UID.",
                    severity="critical",
                    category="kubernetes",
                    path=res.path,
                )
            )
        if "serviceaccountname" not in lower:
            issues.append(
                AuditIssue(
                    title="Default service account in use",
                    description="Using the default service account broadens permissions by default.",
                    recommendation="Specify a least-privileged serviceAccountName and bind roles explicitly.",
                    severity="medium",
                    category="kubernetes",
                    path=res.path,
                )
            )
        if not _network_policy_defined(content):
            issues.append(
                AuditIssue(
                    title="No NetworkPolicy found",
                    description="Workloads are not isolated by network policy.",
                    recommendation="Define NetworkPolicies to restrict ingress/egress as needed.",
                    severity="medium",
                    category="kubernetes",
                    path=res.path,
                )
            )
    return issues


def _network_policy_defined(text: str) -> bool:
    return bool(re.search(r"kind:\\s*NetworkPolicy", text, re.IGNORECASE))

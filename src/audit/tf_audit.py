import re
from typing import List

from ingest.models import AuditIssue, DetectedResource
from ingest.repo_scanner import load_file_snippet


SECURITY_GROUP_PATTERN = re.compile(r"0\.0\.0\.0/0")
SECRET_PATTERN = re.compile(r'(aws_secret_access_key|password|token)\s*=\s*"[^"]+"', re.IGNORECASE)
PROVIDER_PIN_PATTERN = re.compile(r'required_version\s*=\s*"[^"]+"')


def audit(resources: List[DetectedResource]) -> List[AuditIssue]:
    issues: List[AuditIssue] = []
    for res in resources:
        if not res.kind.startswith("terraform"):
            continue
        content = load_file_snippet(res.path, max_lines=400) or ""
        if SECURITY_GROUP_PATTERN.search(content):
            issues.append(
                AuditIssue(
                    title="Security group open to world",
                    description="Ingress/Egress rule allows 0.0.0.0/0.",
                    recommendation="Restrict CIDRs to trusted ranges or use security groups as sources.",
                    severity="critical",
                    category="terraform",
                    path=res.path,
                    metadata={"check": "open_sg"},
                )
            )
        if SECRET_PATTERN.search(content):
            issues.append(
                AuditIssue(
                    title="Potential secret in Terraform config",
                    description="Hard-coded credentials or tokens detected.",
                    recommendation="Use variables with sensitive=true and load from secret managers.",
                    severity="high",
                    category="terraform",
                    path=res.path,
                    metadata={"check": "secret"},
                )
            )
        if "backend \"local\"" in content.lower():
            issues.append(
                AuditIssue(
                    title="Local state backend",
                    description="Terraform state stored locally increases drift and risk of loss.",
                    recommendation="Use a remote backend (S3/GCS/Azure) with state locking.",
                    severity="medium",
                    category="terraform",
                    path=res.path,
                    metadata={"check": "local_backend"},
                )
            )
        if not PROVIDER_PIN_PATTERN.search(content):
            issues.append(
                AuditIssue(
                    title="Terraform version not pinned",
                    description="Lack of required_version causes provider drift across machines.",
                    recommendation="Declare required_version in terraform block.",
                    severity="low",
                    category="terraform",
                    path=res.path,
                    metadata={"check": "version"},
                )
            )
    return issues

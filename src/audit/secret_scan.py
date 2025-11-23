import re
from pathlib import Path
from typing import List

from ingest.models import AuditIssue


_SECRET_REGEX = re.compile(
    r"(aws_secret_access_key|aws_access_key_id|ghp_[a-zA-Z0-9]{36}|ya29\\.[a-zA-Z0-9\\-_]+|AIza[0-9A-Za-z\\-_]{35})"
)


def scan(root: str, include_hidden: bool = False) -> List[AuditIssue]:
    """Shallow regex-based secret scan."""
    issues: List[AuditIssue] = []
    for path in Path(root).rglob("*"):
        if path.is_dir():
            continue
        if not include_hidden and any(part.startswith(".") for part in path.relative_to(root).parts):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        match = _SECRET_REGEX.search(text)
        if match:
            issues.append(
                AuditIssue(
                    title="Potential secret committed",
                    description=f"Pattern resembles a secret/token near: {match.group(0)[:12]}...",
                    recommendation="Rotate affected credentials and move secrets to a manager (Vault/Secrets Manager).",
                    severity="critical",
                    category="secrets",
                    path=str(path),
                )
            )
    return issues

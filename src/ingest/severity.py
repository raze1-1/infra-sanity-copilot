from typing import Dict, Iterable, List, Optional

from ingest.models import AuditIssue

SEVERITY_ORDER = ["critical", "high", "medium", "low"]
_SEVERITY_INDEX = {value: index for index, value in enumerate(SEVERITY_ORDER)}


def _normalize(value: str) -> str:
    return str(value or "").strip().lower()


def severity_rank(severity: str) -> int:
    """Return numeric rank where lower is more severe; unknowns are last."""
    normalized = _normalize(severity)
    return _SEVERITY_INDEX.get(normalized, len(SEVERITY_ORDER))


def filter_by_min_severity(issues: Iterable[AuditIssue], min_severity: Optional[str]) -> List[AuditIssue]:
    """Filter issues at or above a minimum severity."""
    if not min_severity:
        return list(issues)
    normalized = _normalize(min_severity)
    if normalized not in _SEVERITY_INDEX:
        raise ValueError(f"Unknown severity: {min_severity}")
    threshold = severity_rank(normalized)
    return [issue for issue in issues if severity_rank(issue.severity) <= threshold]


def sort_by_severity(issues: Iterable[AuditIssue]) -> List[AuditIssue]:
    """Sort issues by severity (critical -> low) and path/title for stability."""
    return sorted(issues, key=lambda issue: (severity_rank(issue.severity), issue.path, issue.title))


def summarize_severities(issues: Iterable[AuditIssue]) -> Dict[str, int]:
    counts: Dict[str, int] = {level: 0 for level in SEVERITY_ORDER}
    other = 0
    for issue in issues:
        normalized = _normalize(issue.severity)
        if normalized in counts:
            counts[normalized] += 1
        else:
            other += 1
    if other:
        counts["other"] = other
    return counts

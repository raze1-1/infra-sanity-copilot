from ingest.models import AuditIssue
from ingest.severity import filter_by_min_severity, severity_rank, sort_by_severity, summarize_severities


def _issue(severity: str, title: str = "t") -> AuditIssue:
    return AuditIssue(
        title=title,
        description="d",
        recommendation="r",
        severity=severity,
        category="c",
        path="p",
    )


def test_filter_by_min_severity_includes_expected_levels():
    issues = [_issue("low"), _issue("medium"), _issue("high"), _issue("critical")]
    assert [i.severity for i in filter_by_min_severity(issues, None)] == ["low", "medium", "high", "critical"]
    assert [i.severity for i in filter_by_min_severity(issues, "medium")] == ["medium", "high", "critical"]
    assert [i.severity for i in filter_by_min_severity(issues, "CRITICAL")] == ["critical"]


def test_filter_by_min_severity_rejects_unknown():
    issues = [_issue("low")]
    try:
        filter_by_min_severity(issues, "unknown")
    except ValueError as exc:
        assert "Unknown severity" in str(exc)
    else:
        raise AssertionError("Expected ValueError for unknown severity")


def test_sort_and_summarize_severities():
    issues = [_issue("low", "a"), _issue("critical", "b"), _issue("high", "c"), _issue("medium", "d"), _issue("other", "e")]
    ordered = sort_by_severity(issues)
    assert [severity_rank(i.severity) for i in ordered] == sorted([severity_rank(i.severity) for i in issues])
    summary = summarize_severities(issues)
    assert summary["critical"] == 1
    assert summary["high"] == 1
    assert summary["medium"] == 1
    assert summary["low"] == 1
    assert summary["other"] == 1

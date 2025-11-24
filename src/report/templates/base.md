# Infra Sanity Copilot Report

- Target: {{ target }}
- Generated: {{ generated_at }}
- Total Issues: {{ total_issues }}

## Severity Breakdown
{% for severity, count in severity_summary.items() %}- **{{ severity.title() }}**: {{ count }}
{% endfor %}

## Summary by Category
{% for category, items in summary.items() %}- **{{ category }}**: {{ items|length }} issues
{% endfor %}

## Findings
{% for issue in issues %}
### {{ loop.index }}. {{ issue.title }} ({{ issue.severity }})
- Path: {{ issue.path }}
- Category: {{ issue.category }}
- Description: {{ issue.description }}
- Recommendation: {{ issue.recommendation }}
- Autofix Patch: {{ issue.patch_file if issue.patch_file else 'n/a' }}
{% if issue.diff %}
#### Proposed Patch
```
{{ issue.diff }}
```
{% endif %}
{% endfor %}

## Notes
- Reports are heuristics-driven; validate before applying fixes.
- Patches are generated as unified diffs and stored alongside this report.

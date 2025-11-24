import datetime
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional

import markdown2
from jinja2 import Environment, FileSystemLoader, select_autoescape
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from ingest.models import AuditIssue
from ingest.severity import sort_by_severity, summarize_severities


class ReportBuilder:
    def __init__(self, template_dir: str) -> None:
        self.template_dir = Path(template_dir)
        self.env = Environment(
            loader=FileSystemLoader(self.template_dir),
            autoescape=select_autoescape(["md"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )

    def build_markdown(self, target: str, issues: List[AuditIssue], output_path: str) -> str:
        template = self.env.get_template("base.md")
        summary: Dict[str, List[AuditIssue]] = defaultdict(list)
        for issue in issues:
            summary[issue.category].append(issue)
        ordered_issues = sort_by_severity(issues)
        rendered = template.render(
            target=target,
            generated_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            total_issues=len(issues),
            issues=ordered_issues,
            summary=summary,
            severity_summary=summarize_severities(issues),
        )
        out_path = Path(output_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        return str(out_path)

    def build_pdf(self, markdown_path: str, pdf_path: str) -> str:
        text = Path(markdown_path).read_text(encoding="utf-8")
        html = markdown2.markdown(text)
        doc = SimpleDocTemplate(pdf_path, pagesize=LETTER)
        styles = getSampleStyleSheet()
        story = []
        for line in html.splitlines():
            if not line.strip():
                story.append(Spacer(1, 10))
                continue
            story.append(Paragraph(line, styles["Normal"]))
            story.append(Spacer(1, 4))
        doc.build(story)
        return pdf_path


def write_report(target: str, issues: List[AuditIssue], output_dir: str, generate_pdf: bool = False) -> Dict[str, Optional[str]]:
    builder = ReportBuilder(template_dir=Path(__file__).parent / "templates")
    md_path = Path(output_dir) / "report.md"
    pdf_path = Path(output_dir) / "report.pdf"
    markdown_file = builder.build_markdown(target, issues, str(md_path))
    pdf_file = builder.build_pdf(markdown_file, str(pdf_path)) if generate_pdf else None
    return {"markdown": markdown_file, "pdf": pdf_file}

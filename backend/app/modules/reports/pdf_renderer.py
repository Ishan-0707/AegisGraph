"""Pure-Python structured PDF and Markdown renderer for AegisGraph security reports."""

import hashlib
import json
from io import BytesIO
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def render_report_markdown(content: dict[str, Any]) -> str:
    """Render report JSON structure into clean portable Markdown."""
    meta = content.get("metadata", {})
    lines = [
        f"# {meta.get('title', 'AegisGraph Security Report')}",
        "",
        f"- **Report Type:** `{meta.get('report_type')}`",
        f"- **Workspace:** {meta.get('workspace_name')} (`{meta.get('workspace_id')}`)",
        f"- **Generated At:** `{meta.get('generated_at')}`",
        f"- **Scope:** {meta.get('scope_summary')}",
        "",
        "## Executive Summary",
        content.get("executive_summary", ""),
        "",
        "## Verified Facts & Observed Evidence",
        "```json",
        json.dumps(content.get("verified_facts", {}), indent=2, default=str),
        "```",
        "",
        "## Inferred Signals & Modeled Analytics",
        "```json",
        json.dumps(content.get("inferred_signals", {}), indent=2, default=str),
        "```",
        "",
        "## Simulated Outcomes (Counterfactual Only)",
        "```json",
        json.dumps(content.get("simulated_results", {}), indent=2, default=str),
        "```",
        "",
        "## Defensive Recommendations",
    ]
    for rec in content.get("recommendations", []):
        lines.append(f"- {rec}")
    lines.extend(
        [
            "",
            "## Methodology & Limitations",
            content.get("methodology_and_limitations", {}).get("methodology", ""),
        ]
    )
    for lim in content.get("methodology_and_limitations", {}).get("limitations", []):
        lines.append(f"- {lim}")
    return "\n".join(lines)


def render_report_pdf_bytes(content: dict[str, Any]) -> bytes:
    """Render structured report payload into a valid PDF document via ReportLab."""
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=str(content.get("metadata", {}).get("title", "AegisGraph Report")),
        author="AegisGraph Platform",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "AegisTitle",
        parent=styles["Title"],
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=8,
    )
    heading_style = ParagraphStyle(
        "AegisHeading",
        parent=styles["Heading2"],
        fontSize=12,
        leading=15,
        textColor=colors.HexColor("#1E3A8A"),
        spaceBefore=12,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "AegisBody",
        parent=styles["BodyText"],
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
        spaceAfter=4,
    )
    mono_style = ParagraphStyle(
        "AegisMono",
        parent=styles["BodyText"],
        fontName="Courier",
        fontSize=8,
        leading=10.5,
        textColor=colors.HexColor("#334155"),
        spaceAfter=4,
    )

    meta = content.get("metadata", {})
    story: list[Any] = [
        Paragraph(escape(str(meta.get("title", "AegisGraph Security Report"))), title_style),
        Paragraph(
            escape(
                f"Workspace: {meta.get('workspace_name', '')} | "
                f"Type: {meta.get('report_type', '')} | "
                f"Generated: {meta.get('generated_at', '')}"
            ),
            body_style,
        ),
        Spacer(1, 8),
    ]

    meta_table = Table(
        [
            ["Report ID", str(meta.get("report_id", ""))],
            ["Scope", str(meta.get("scope_summary", "Full workspace"))],
            ["Provenance", ", ".join(content.get("provenance_sources", [])) or "Workspace DB"],
        ],
        colWidths=[1.4 * inch, 5.7 * inch],
    )
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
                ("BACKGROUND", (1, 0), (1, -1), colors.HexColor("#F8FAFC")),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(meta_table)

    story.append(Paragraph("1. Executive Summary", heading_style))
    story.append(Paragraph(escape(str(content.get("executive_summary", ""))), body_style))

    for idx, (sec_title, sec_key) in enumerate(
        [
            ("Verified Facts & Observed Evidence", "verified_facts"),
            ("Inferred Signals & Modeled Analytics", "inferred_signals"),
            ("Simulated Outcomes (Non-Destructive Counterfactual)", "simulated_results"),
        ],
        start=2,
    ):
        story.append(Paragraph(f"{idx}. {sec_title}", heading_style))
        sec_data = content.get(sec_key) or {}
        if not sec_data:
            story.append(
                Paragraph("No records in this category for the selected report scope.", body_style)
            )
        else:
            serialized = json.dumps(sec_data, indent=2, default=str)[:3200]
            for line in serialized.splitlines():
                story.append(Paragraph(escape(line).replace(" ", "&nbsp;"), mono_style))

    story.append(Paragraph("5. Defensive Recommendations", heading_style))
    recs = content.get("recommendations") or []
    for rec in recs:
        story.append(Paragraph(f"&bull; {escape(str(rec))}", body_style))

    meth = content.get("methodology_and_limitations", {})
    story.append(Paragraph("6. Methodology & Limitations", heading_style))
    story.append(Paragraph(escape(str(meth.get("methodology", ""))), body_style))
    for lim in meth.get("limitations", []):
        story.append(Paragraph(f"- {escape(str(lim))}", body_style))

    doc.build(story)
    return buf.getvalue()


def persist_report_artifact(
    *,
    base_dir: str,
    workspace_id: str,
    report_id: str,
    report_format: str,
    content: dict[str, Any],
) -> tuple[str, str]:
    """Write generated JSON, PDF, or Markdown report safely and return (rel_path, sha256)."""
    root = Path(base_dir).resolve()
    ws_dir = (root / workspace_id).resolve()
    if not ws_dir.is_relative_to(root):
        raise ValueError("Invalid workspace directory for report output.")
    ws_dir.mkdir(parents=True, exist_ok=True)

    if report_format == "pdf":
        ext = "pdf"
        raw = render_report_pdf_bytes(content)
    elif report_format == "markdown":
        ext = "md"
        raw = render_report_markdown(content).encode("utf-8")
    else:
        ext = "json"
        raw = json.dumps(content, indent=2, default=str).encode("utf-8")

    filename = f"{report_id}.{ext}"
    dest = (ws_dir / filename).resolve()
    if not dest.is_relative_to(ws_dir):
        raise ValueError("Blocked path traversal in report artifact path.")
    dest.write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()
    return f"{workspace_id}/{filename}", sha

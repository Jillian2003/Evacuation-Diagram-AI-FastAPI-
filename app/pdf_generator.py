from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any

from reportlab.lib.pagesizes import LETTER  # type: ignore
from reportlab.lib.styles import getSampleStyleSheet # type: ignore
from reportlab.lib import colors  # type: ignore
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, ListFlowable, ListItem # type: ignore


BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def generate_pdf(
    place_name: str,
    building_name: str,
    floor: str,
    category: str,
    vision_results: Dict[str, str],
    deficiencies: List[str],
    risk: Dict[str, Any],
) -> str:
    """Generate a PDF compliance-style report and return its relative path."""

    safe_name = "".join(c for c in building_name if c.isalnum() or c in ("_", "-")).strip() or "building"
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{safe_name}_evac_report_{timestamp}.pdf"
    pdf_path = REPORTS_DIR / filename

    doc = SimpleDocTemplate(str(pdf_path), pagesize=LETTER)
    styles = getSampleStyleSheet()
    story = []

    # Title
    story.append(Paragraph("Evacuation Diagram Risk Assessment Report", styles["Title"]))
    story.append(Spacer(1, 12))

    # Executive Summary
    story.append(Paragraph("Executive Summary", styles["Heading2"]))
    summary_text = (
        f"Place: {place_name}<br/>"
        f"Building: {building_name}<br/>"
        f"Floor: {floor}<br/>"
        f"Category: {category}<br/>"
    )
    summary_text += (
        f"Overall risk level: <b>{risk.get('risk_level', 'UNKNOWN')}</b> "
        f"with risk score {risk.get('risk_score', 0)}/100 "
        f"and compliance {risk.get('compliance_percentage', 0)}%."
    )
    story.append(Paragraph(summary_text, styles["BodyText"]))
    story.append(Spacer(1, 12))

    # Risk Score section
    story.append(Paragraph("Risk Score", styles["Heading2"]))
    risk_text = (
        "The weighted risk score is derived from missing or unclear elements on the "
        "evacuation diagram. Higher scores indicate more potentially significant gaps "
        "relative to common life safety and accessibility expectations."
    )
    story.append(Paragraph(risk_text, styles["BodyText"]))
    story.append(Spacer(1, 8))

    story.append(
        Paragraph(
            f"Computed risk level: <b>{risk.get('risk_level', 'UNKNOWN')}</b> "
            f"(risk score: {risk.get('risk_score', 0)}/100; "
            f"compliance: {risk.get('compliance_percentage', 0)}%).",
            styles["BodyText"],
        )
    )
    story.append(Spacer(1, 12))

    # Priority Ranking
    story.append(Paragraph("Priority Ranking", styles["Heading2"]))
    ranked_items = risk.get("priority_ranking", []) or []
    if ranked_items:
        bullet_items = [
            ListItem(
                Paragraph(f"{item['element']} (weight {item['weight']})", styles["BodyText"]),
                bulletColor=colors.black,
            )
            for item in ranked_items
        ]
        story.append(ListFlowable(bullet_items, bulletType="bullet"))
    else:
        story.append(Paragraph("No penalized elements were identified by the checklist.", styles["BodyText"]))
    story.append(Spacer(1, 12))

    # Penalty Breakdown
    story.append(Paragraph("Penalty Breakdown", styles["Heading2"]))
    breakdown = risk.get("penalty_breakdown", {}) or {}
    if isinstance(breakdown, dict) and breakdown:
        bullet_items = [
            ListItem(
                Paragraph(f"{k}: {v}", styles["BodyText"]),
                bulletColor=colors.black,
            )
            for k, v in breakdown.items()
        ]
        story.append(ListFlowable(bullet_items, bulletType="bullet"))
    else:
        story.append(Paragraph("No penalties were applied.", styles["BodyText"]))
    story.append(Spacer(1, 12))

    # Regulatory References
    story.append(Paragraph("Regulatory References", styles["Heading2"]))
    refs_text = (
        "This analysis references elements commonly discussed in standards such as "
        "OSHA 29 CFR 1910.38 (Emergency Action Plans), NFPA 101 Life Safety Code, "
        "and ADA Standards for Accessible Design. This report does not constitute a "
        "formal legal or code compliance determination."
    )
    story.append(Paragraph(refs_text, styles["BodyText"]))
    story.append(Spacer(1, 12))

    # Disclaimer
    story.append(Paragraph("Disclaimer", styles["Heading2"]))
    disclaimer_text = (
        "This automated analysis is preliminary and should be reviewed by a certified "
        "safety professional. It is provided for informational and research purposes "
        "only and does not replace a full code compliance review."
    )
    story.append(Paragraph(disclaimer_text, styles["BodyText"]))

    doc.build(story)

    # Return path relative to app root, served via StaticFiles
    return f"/reports/{filename}"

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
)
from reportlab.lib.styles import getSampleStyleSheet

import os


def generate_pdf_report(scan_data: dict, filename: str):
    doc = SimpleDocTemplate(filename)
    styles = getSampleStyleSheet()

    content = []

    content.append(
        Paragraph("SecureScope AI Security Report", styles["Title"])
    )

    content.append(Spacer(1, 12))

    content.append(
        Paragraph(
            f"Target URL: {scan_data['target_url']}",
            styles["BodyText"],
        )
    )

    content.append(
        Paragraph(
            f"Security Score: {scan_data['security_score']['score']}/100",
            styles["BodyText"],
        )
    )

    content.append(
        Paragraph(
            f"Risk Level: {scan_data['security_score']['risk_level']}",
            styles["BodyText"],
        )
    )

    content.append(Spacer(1, 12))

    ai = scan_data["ai_analysis"]

    content.append(
        Paragraph("Executive Summary", styles["Heading1"])
    )

    content.append(
        Paragraph(ai["executive_summary"], styles["BodyText"])
    )

    content.append(Spacer(1, 12))

    content.append(
        Paragraph("Key Findings", styles["Heading1"])
    )

    for finding in ai["key_findings"]:
        content.append(
            Paragraph(f"• {finding}", styles["BodyText"])
        )

    content.append(Spacer(1, 12))

    content.append(
        Paragraph("Recommendations", styles["Heading1"])
    )

    for item in ai["priority_recommendations"]:
        content.append(
            Paragraph(f"• {item}", styles["BodyText"])
        )

    doc.build(content)

    return os.path.abspath(filename)
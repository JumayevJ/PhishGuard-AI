import csv
import io
import json
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


def export_report(report: dict, format: str) -> tuple[bytes, str]:
    if format == "json":
        return json.dumps(report, indent=2).encode(), "application/json"
    if format == "csv":
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["field", "value"])
        for key, value in report.items():
            text = json.dumps(value) if isinstance(value, (list, dict)) else str(value)
            if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
                text = "'" + text
            writer.writerow([key, text])
        return output.getvalue().encode("utf-8-sig"), "text/csv"
    output_bytes = io.BytesIO()
    styles = getSampleStyleSheet()
    styles["Title"].textColor = colors.HexColor("#0d5864")
    story = [Paragraph("PhishGuard AI - Scan Report", styles["Title"]), Spacer(1, 18)]
    for key in [
        "id",
        "created_at",
        "scan_type",
        "sanitized_input",
        "classification",
        "risk_score",
        "analysis_mode",
        "model_version",
        "prediction_probability",
        "model_threshold",
        "explanation",
    ]:
        value = report.get(key)
        displayed_value = "Not available" if value is None else str(value)
        story.append(
            Paragraph(
                f"<b>{escape(key.replace('_', ' ').title())}:</b> {escape(displayed_value)}",
                styles["BodyText"],
            )
        )
        story.append(Spacer(1, 8))
    for title, items in [
        ("Indicators", [i["description"] for i in report["indicators"]]),
        ("Recommendations", report["recommendations"]),
        ("Limitations", report["limitations"]),
    ]:
        story.append(Paragraph(title, styles["Heading2"]))
        for item in items:
            story.append(Paragraph(escape(str(item)), styles["BodyText"]))
            story.append(Spacer(1, 8))

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#5b6978"))
        canvas.drawString(54, 23, "PhishGuard AI | Private investigation report")
        canvas.drawRightString(document.pagesize[0] - 54, 23, f"Page {document.page}")
        canvas.restoreState()

    SimpleDocTemplate(
        output_bytes,
        title="PhishGuard AI Scan Report",
        author="PhishGuard AI",
        leftMargin=54,
        rightMargin=54,
        topMargin=42,
        bottomMargin=42,
    ).build(story, onFirstPage=footer, onLaterPages=footer)
    return output_bytes.getvalue(), "application/pdf"

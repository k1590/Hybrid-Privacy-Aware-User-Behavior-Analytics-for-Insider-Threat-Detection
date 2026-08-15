"""report.py -- SOC PDF report built from the REAL pipeline output
(results/final_output.csv). All counts are computed from the data; nothing
is hardcoded."""

from pathlib import Path

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
)

RESULTS_DIR = Path("results")


def generate_report(df):
    """Build results/report.pdf from the engine output frame."""
    if df is None or df.empty:
        df = pd.read_csv(RESULTS_DIR / "final_output.csv")
    df["user"] = df["user"].astype(str)
    df["final_risk"] = df["final_risk"].fillna(0).astype(int)
    df["hybrid_risk"] = df["hybrid_risk"].fillna(0.0)

    doc = SimpleDocTemplate(str(RESULTS_DIR / "report.pdf"), pagesize=A4)
    styles = getSampleStyleSheet()

    content = []
    content.append(Paragraph("Insider Threat Report", styles["Title"]))
    content.append(Spacer(1, 8))

    high_risk = df[df["final_risk"] >= 2]
    suspicious = df[df["final_risk"] == 1]
    normal = df[df["final_risk"] == 0]
    alerts = df[df["alert"] == "HIGH RISK"]
    drift_users = df[df.get("drift_flag", pd.Series(0, index=df.index)) == 1]

    summary = [
        ("Total users analysed", len(df)),
        ("High risk", len(high_risk)),
        ("Suspicious", len(suspicious)),
        ("Normal", len(normal)),
        ("High-risk alerts", len(alerts)),
        ("Users with behavioral drift", int(drift_users["user"].nunique())),
        ("Top hybrid risk", f"{df['hybrid_risk'].max():.3f}"),
    ]
    content.append(Paragraph("<b>Summary (from final_output.csv)</b>",
                             styles["Heading2"]))
    for label, value in summary:
        content.append(Paragraph(f"{label}: {value}", styles["Normal"]))
    content.append(Spacer(1, 10))

    if not high_risk.empty:
        content.append(Paragraph(
            "<b>High Risk Users (detail)</b>", styles["Heading2"]))
        cols = ["user", "hybrid_risk", "ml_prob", "global_anomaly_score",
                "profile_anomaly", "drift_score", "alert"]
        cols = [c for c in cols if c in high_risk.columns]
        data = [cols] + high_risk[cols].round(3).values.tolist()
        t = Table(data, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
        ]))
        content.append(t)
        content.append(Spacer(1, 10))

    if not drift_users.empty:
        content.append(Paragraph(
            "<b>Users flagged for behavioral drift</b>", styles["Heading2"]))
        cols = ["user", "hybrid_risk", "baseline_login", "drift_score"]
        cols = [c for c in cols if c in drift_users.columns]
        data = [cols] + drift_users[cols].round(3).values.tolist()
        t = Table(data, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
        ]))
        content.append(t)

    doc.build(content)
    return RESULTS_DIR / "report.pdf"


if __name__ == "__main__":
    out = generate_report(pd.read_csv(RESULTS_DIR / "final_output.csv"))
    print(f"Report written: {out}")
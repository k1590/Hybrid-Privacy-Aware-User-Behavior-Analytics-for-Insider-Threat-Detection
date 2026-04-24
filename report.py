from reportlab.platypus import SimpleDocTemplate, Paragraph
from reportlab.lib.styles import getSampleStyleSheet

def generate_report(df):
    doc = SimpleDocTemplate("results/report.pdf")
    styles = getSampleStyleSheet()

    content = []
    content.append(Paragraph("Insider Threat Report", styles['Title']))

    high_risk = df[df['final_risk'] >= 2]

    content.append(Paragraph(f"High Risk Users: {len(high_risk)}", styles['Normal']))

    for _, row in high_risk.iterrows():
        content.append(Paragraph(f"User {row['user']} → HIGH RISK", styles['Normal']))

    doc.build(content)
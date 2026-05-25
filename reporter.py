import json
import os
from collections import Counter

from config import REPORT_JSON, REPORT_TXT


os.makedirs("reports", exist_ok=True)


def generate_json_report(results):
    with open(REPORT_JSON, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)


def generate_text_report(results):
    with open(REPORT_TXT, "w", encoding="utf-8") as report:
        report.write("=== AI PHISHING EMAIL DETECTOR REPORT V14 ===\n\n")

        total = len(results)
        phishing = len([r for r in results if r["classification"] == "PHISHING"])
        safe = len([r for r in results if r["classification"] == "SAFE"])
        severity_counts = Counter(r["severity"] for r in results)

        report.write(f"Total Emails Scanned: {total}\n")
        report.write(f"Phishing Emails: {phishing}\n")
        report.write(f"Safe Emails: {safe}\n")
        report.write(f"Severity Summary: {dict(severity_counts)}\n\n")

        report.write("=== Detailed Results ===\n\n")

        for result in results:
            report.write(f"Email ID: {result['id']}\n")
            report.write(f"Sender: {result['sender']}\n")
            report.write(f"Subject: {result['subject']}\n")
            report.write(f"Classification: {result['classification']}\n")
            report.write(f"Severity: {result['severity']}\n")
            report.write(f"Threat Score: {result['threat_score']}/100\n")
            report.write(f"Keywords: {result['keyword_hits']}\n")
            report.write(f"Suspicious URLs: {result['suspicious_urls']}\n")
            report.write(f"Suspicious Attachments: {result['suspicious_attachments']}\n")
            report.write("-" * 50 + "\n")
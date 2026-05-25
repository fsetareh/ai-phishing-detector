import json

from config import DATA_FILE
from detector import (
    detect_keywords,
    detect_suspicious_urls,
    detect_suspicious_attachments,
    detect_sender_risk,
    calculate_threat_score,
    classify_severity,
    classify_email
)


def load_emails():
    with open(DATA_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def analyze_email(email):
    combined_text = f"{email['subject']} {email['body']}"

    keyword_hits = detect_keywords(combined_text)
    suspicious_urls = detect_suspicious_urls(email.get("urls", []))
    suspicious_attachments = detect_suspicious_attachments(email.get("attachments", []))
    risky_sender = detect_sender_risk(email["sender"])

    score = calculate_threat_score(
        keyword_hits,
        suspicious_urls,
        suspicious_attachments,
        risky_sender
    )

    severity = classify_severity(score)
    classification = classify_email(score)

    return {
        "id": email["id"],
        "sender": email["sender"],
        "subject": email["subject"],
        "classification": classification,
        "severity": severity,
        "threat_score": score,
        "keyword_hits": keyword_hits,
        "suspicious_urls": suspicious_urls,
        "suspicious_attachments": suspicious_attachments,
        "risky_sender": risky_sender
    }


def analyze_all_emails():
    emails = load_emails()
    results = []

    for email in emails:
        results.append(analyze_email(email))

    return results
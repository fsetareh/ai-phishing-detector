import re
from urllib.parse import urlparse

from config import (
    PHISHING_KEYWORDS,
    SUSPICIOUS_DOMAINS,
    SUSPICIOUS_EXTENSIONS
)


def extract_domain(url):
    try:
        parsed = urlparse(url)
        return parsed.netloc.lower()
    except Exception:
        return "unknown"


def detect_keywords(text):
    found = []
    text = text.lower()

    for keyword in PHISHING_KEYWORDS:
        if keyword in text:
            found.append(keyword)

    return found


def detect_suspicious_urls(urls):
    suspicious = []

    for url in urls:
        domain = extract_domain(url)

        if domain in SUSPICIOUS_DOMAINS:
            suspicious.append(url)

        if url.startswith("http://"):
            suspicious.append(url)

    return list(set(suspicious))


def detect_suspicious_attachments(attachments):
    suspicious = []

    for file in attachments:
        file_lower = file.lower()

        for ext in SUSPICIOUS_EXTENSIONS:
            if file_lower.endswith(ext):
                suspicious.append(file)

    return suspicious


def detect_sender_risk(sender):
    sender = sender.lower()

    for domain in SUSPICIOUS_DOMAINS:
        if domain in sender:
            return True

    return False


def calculate_threat_score(keyword_hits, suspicious_urls, suspicious_attachments, risky_sender):
    score = 0

    score += len(keyword_hits) * 8
    score += len(suspicious_urls) * 20
    score += len(suspicious_attachments) * 25

    if risky_sender:
        score += 25

    return min(score, 100)


def classify_severity(score):
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def classify_email(score):
    return "PHISHING" if score >= 50 else "SAFE"
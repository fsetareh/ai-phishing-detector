# AI Phishing Email Detector Dashboard V14

A real-time AI-powered phishing email detection and cybersecurity monitoring system built with Python.

This project analyzes suspicious emails, detects phishing indicators, generates threat scores, classifies severity levels, creates reports, and visualizes security analytics in a professional SOC-style dashboard.

---

# Features

- Real-time phishing email analysis
- Suspicious keyword detection
- Suspicious URL detection
- Malicious attachment detection
- AI-style threat scoring system
- Severity classification system
- JSON report generation
- TXT report generation
- Interactive HTML dashboard
- SOC-style cybersecurity interface
- Dark mode dashboard UI
- Chart visualizations
- Modular Python architecture
- GitHub portfolio ready

---

# Technologies Used

- Python 3
- HTML/CSS
- Chart.js
- JSON
- Cybersecurity event analysis
- Threat intelligence simulation
- AI-style risk scoring

---

# Project Structure

```text
ai-phishing-detector/
│
├── data/
│   └── sample_emails.json
│
├── reports/
│   ├── dashboard.html
│   ├── phishing_report.json
│   └── phishing_report.txt
│
├── screenshots/
│   ├── dashboard.png
│   └── terminal.png
│
├── detector.py
├── analyzer.py
├── reporter.py
├── dashboard.py
├── config.py
├── main.py
├── requirements.txt
├── README.md
└── .gitignore
```

---

# Installation

Clone the repository:

```bash
git clone https://github.com/fsetareh/ai-phishing-detector.git
```

Move into the project directory:

```bash
cd ai-phishing-detector
```

Install dependencies:

```bash
pip install -r requirements.txt
```

---

# Run the Project

```bash
python main.py
```

---

# Generated Reports

After running the project, the following files are automatically generated:

- reports/phishing_report.json
- reports/phishing_report.txt
- reports/dashboard.html

---

# Dashboard Preview

## Dashboard

![Dashboard](./screenshots/dashboard.png)

---

## Live Terminal Monitoring

![Terminal](./screenshots/terminal.png)

---

# Threat Detection Capabilities

The system can detect:

- Phishing keywords
- Fake login requests
- Credential theft attempts
- Suspicious external domains
- Malicious attachments
- Insecure HTTP URLs
- Social engineering indicators

---

# Severity Levels

| Severity | Description |
|---|---|
| LOW | Minimal risk |
| MEDIUM | Suspicious activity |
| HIGH | Dangerous phishing indicators |
| CRITICAL | Severe phishing threat |

---

# Sample Detection Output

```text
[PHISHING] ID: 1
Sender: security@bank-verification-login.net
Score: 100/100
Severity: CRITICAL

Keywords:
- urgent
- verify
- password

Suspicious URLs:
- http://bank-verification-login.net/login

Suspicious Attachments:
- invoice.zip
```

---

# Future Improvements

- Real machine learning integration
- NLP-based email analysis
- Geo-IP threat intelligence
- Real email inbox integration
- SIEM integration
- Database support
- Live API scanning
- User authentication system

---

# Author

Fatemeh Setareh

Cybersecurity & AI Portfolio Project

GitHub:
https://github.com/fsetareh

---
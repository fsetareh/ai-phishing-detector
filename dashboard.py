import os
from collections import Counter

from config import DASHBOARD_HTML


os.makedirs("reports", exist_ok=True)


def generate_dashboard(results):
    total = len(results)
    phishing = len([r for r in results if r["classification"] == "PHISHING"])
    safe = len([r for r in results if r["classification"] == "SAFE"])

    severity_counts = Counter(r["severity"] for r in results)

    low = severity_counts.get("LOW", 0)
    medium = severity_counts.get("MEDIUM", 0)
    high = severity_counts.get("HIGH", 0)
    critical = severity_counts.get("CRITICAL", 0)

    rows = ""

    for result in results:
        rows += f"""
        <tr>
            <td>{result["id"]}</td>
            <td>{result["sender"]}</td>
            <td>{result["subject"]}</td>
            <td class="{result["classification"]}">{result["classification"]}</td>
            <td class="{result["severity"]}">{result["severity"]}</td>
            <td>{result["threat_score"]}/100</td>
            <td>{", ".join(result["keyword_hits"]) if result["keyword_hits"] else "None"}</td>
            <td>{", ".join(result["suspicious_urls"]) if result["suspicious_urls"] else "None"}</td>
            <td>{", ".join(result["suspicious_attachments"]) if result["suspicious_attachments"] else "None"}</td>
        </tr>
        """

    html = f"""
<!DOCTYPE html>
<html>
<head>
<title>AI Phishing Email Detector Dashboard</title>

<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>

<style>
body {{
    font-family: Arial, sans-serif;
    background-color: #111827;
    color: white;
    padding: 20px;
}}

h1, h2 {{
    color: #38bdf8;
}}

.grid {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 15px;
    margin-bottom: 25px;
}}

.card {{
    background-color: #1f2937;
    padding: 18px;
    border-radius: 12px;
}}

.card p {{
    font-size: 28px;
    font-weight: bold;
}}

.chart-grid {{
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 20px;
    margin-bottom: 25px;
}}

.chart-card {{
    background-color: #1f2937;
    padding: 20px;
    border-radius: 12px;
    height: 360px;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    background-color: #1f2937;
}}

th, td {{
    border: 1px solid #374151;
    padding: 8px;
    text-align: left;
}}

th {{
    background-color: #0f172a;
}}

.PHISHING {{
    color: #f87171;
    font-weight: bold;
}}

.SAFE {{
    color: #4ade80;
    font-weight: bold;
}}

.CRITICAL {{
    color: #fb7185;
    font-weight: bold;
}}

.HIGH {{
    color: #f87171;
    font-weight: bold;
}}

.MEDIUM {{
    color: #facc15;
    font-weight: bold;
}}

.LOW {{
    color: #4ade80;
    font-weight: bold;
}}

.footer {{
    color: #9ca3af;
    margin-top: 20px;
    font-size: 13px;
}}
</style>
</head>

<body>

<h1>AI Phishing Email Detector Dashboard V14</h1>

<div class="grid">
    <div class="card">
        <h3>Total Emails</h3>
        <p>{total}</p>
    </div>
    <div class="card">
        <h3>Phishing</h3>
        <p class="PHISHING">{phishing}</p>
    </div>
    <div class="card">
        <h3>Safe</h3>
        <p class="SAFE">{safe}</p>
    </div>
    <div class="card">
        <h3>Critical</h3>
        <p class="CRITICAL">{critical}</p>
    </div>
</div>

<div class="chart-grid">
    <div class="chart-card">
        <h2>Classification Summary</h2>
        <canvas id="classificationChart"></canvas>
    </div>

    <div class="chart-card">
        <h2>Severity Summary</h2>
        <canvas id="severityChart"></canvas>
    </div>
</div>

<h2>Email Threat Analysis</h2>

<table>
<tr>
    <th>ID</th>
    <th>Sender</th>
    <th>Subject</th>
    <th>Classification</th>
    <th>Severity</th>
    <th>Threat Score</th>
    <th>Keywords</th>
    <th>Suspicious URLs</th>
    <th>Attachments</th>
</tr>
{rows}
</table>

<div class="footer">
AI Phishing Email Detector V14 | Cybersecurity + AI Portfolio Project
</div>

<script>
new Chart(document.getElementById('classificationChart'), {{
    type: 'doughnut',
    data: {{
        labels: ['Phishing', 'Safe'],
        datasets: [{{
            data: [{phishing}, {safe}],
            backgroundColor: ['#ef4444', '#22c55e']
        }}]
    }},
    options: {{
        responsive: true,
        maintainAspectRatio: false,
        plugins: {{
            legend: {{
                labels: {{
                    color: 'white'
                }}
            }}
        }}
    }}
}});

new Chart(document.getElementById('severityChart'), {{
    type: 'bar',
    data: {{
        labels: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
        datasets: [{{
            label: 'Severity Count',
            data: [{low}, {medium}, {high}, {critical}],
            backgroundColor: ['#22c55e', '#eab308', '#ef4444', '#fb7185']
        }}]
    }},
    options: {{
        responsive: true,
        maintainAspectRatio: false,
        plugins: {{
            legend: {{
                labels: {{
                    color: 'white'
                }}
            }}
        }},
        scales: {{
            x: {{
                ticks: {{ color: 'white' }}
            }},
            y: {{
                ticks: {{ color: 'white' }}
            }}
        }}
    }}
}});
</script>

</body>
</html>
"""

    with open(DASHBOARD_HTML, "w", encoding="utf-8") as file:
        file.write(html)
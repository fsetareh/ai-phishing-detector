from colorama import Fore, init

from analyzer import analyze_all_emails
from reporter import generate_json_report, generate_text_report
from dashboard import generate_dashboard

init(autoreset=True)


def main():
    print(Fore.CYAN + "\n=== AI Phishing Email Detector V14 ===")
    print(Fore.CYAN + "Scanning emails for phishing indicators...\n")

    results = analyze_all_emails()

    for result in results:
        color = Fore.GREEN

        if result["classification"] == "PHISHING":
            color = Fore.RED

        print(
            color +
            f"[{result['classification']}] "
            f"ID: {result['id']} | "
            f"Sender: {result['sender']} | "
            f"Score: {result['threat_score']}/100 | "
            f"Severity: {result['severity']}"
        )

        if result["keyword_hits"]:
            print(Fore.YELLOW + f"  Keywords: {result['keyword_hits']}")

        if result["suspicious_urls"]:
            print(Fore.MAGENTA + f"  Suspicious URLs: {result['suspicious_urls']}")

        if result["suspicious_attachments"]:
            print(Fore.RED + f"  Suspicious Attachments: {result['suspicious_attachments']}")

    generate_json_report(results)
    generate_text_report(results)
    generate_dashboard(results)

    print(Fore.CYAN + "\nReports generated:")
    print(Fore.CYAN + "- reports/phishing_report.json")
    print(Fore.CYAN + "- reports/phishing_report.txt")
    print(Fore.CYAN + "- reports/dashboard.html")


if __name__ == "__main__":
    main()
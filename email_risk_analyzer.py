
import csv
import re
import argparse
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlparse

URGENT_WORDS = [
    "urgent", "verify now", "immediately",
    "account suspended", "action required",
    "password expires", "payment overdue",
    "confirm your account"
]

def get_domain(email):
    address = parseaddr(str(email))[1].lower()
    return address.split("@")[-1] if "@" in address else ""

def analyze_email(row):
    score = 0
    findings = []

    sender = row.get("From", "")
    reply = row.get("ReplyTo", "")
    subject = row.get("Subject", "").lower()
    spf = row.get("SPF", "").lower()
    dkim = row.get("DKIM", "").lower()
    link = row.get("BodyLinkDomain", "").lower()
    attachment = row.get("HasAttachment", "").lower()

    # 1. Check sender and reply-to mismatch
    if reply and get_domain(sender) != get_domain(reply):
        score += 25
        findings.append("Sender and Reply-To domain mismatch")

    # 2. SPF check
    if spf == "fail":
        score += 20
        findings.append("SPF authentication failed")
    elif spf in ["softfail", "none", "temperror", "permerror"]:
        score += 12
        findings.append("SPF authentication concern")

    # 3. DKIM check
    if dkim == "fail":
        score += 18
        findings.append("DKIM authentication failed")
    elif dkim in ["softfail", "none", "temperror", "permerror"]:
        score += 10
        findings.append("DKIM authentication concern")

    # 4. Urgent language detection
    if any(word in subject for word in URGENT_WORDS):
        score += 15
        findings.append("Urgent or threatening subject")

    # 5. Suspicious link detection
    if link:
        if link.endswith((".invalid", ".xyz", ".top", ".click", ".zip")):
            score += 25
            findings.append("Suspicious link domain")
        elif not link.endswith((".example", "example.com",
                                "example.net", "example.org")):
            score += 10
            findings.append("Unfamiliar link domain")

    # 6. Attachment check
    if attachment in ["yes", "true", "1"]:
        score += 10
        findings.append("Email contains an attachment")

    score = min(score, 100)

    if score >= 60:
        risk = "High"
    elif score >= 30:
        risk = "Medium"
    else:
        risk = "Low"

    return score, risk, findings


def analyze_csv(filename):
    with open(filename, newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        results = []

        for row in reader:
            score, risk, findings = analyze_email(row)

            results.append({
                "MessageID": row.get("MessageID", ""),
                "RiskScore": score,
                "RiskLevel": risk,
                "Findings": "; ".join(findings)
            })

    with open("email_analysis_results.csv", "w",
              newline="", encoding="utf-8") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=[
                "MessageID", "RiskScore",
                "RiskLevel", "Findings"
            ]
        )
        writer.writeheader()
        writer.writerows(results)

    print("\nEMAIL ANALYSIS COMPLETED")
    print("------------------------")
    print("Total emails analyzed:", len(results))
    print("Results saved in email_analysis_results.csv")


def analyze_eml(filename):
    with open(filename, "rb") as file:
        msg = BytesParser(policy=policy.default).parse(file)

    score = 0
    findings = []

    sender = parseaddr(msg.get("From", ""))[1]
    reply = parseaddr(msg.get("Reply-To", ""))[1]
    return_path = parseaddr(msg.get("Return-Path", ""))[1]

    if sender and reply and get_domain(sender) != get_domain(reply):
        score += 25
        findings.append("Reply-To domain mismatch")

    if sender and return_path and get_domain(sender) != get_domain(return_path):
        score += 15
        findings.append("Return-Path mismatch")

    received = msg.get_all("Received", [])
    if not received:
        score += 5
        findings.append("No Received header found")

    auth = " ".join(msg.get_all("Authentication-Results", []))

    for method, points in [("spf", 20), ("dkim", 18)]:
        match = re.search(
            rf"\b{method}\s*=\s*(fail|softfail|none)",
            auth, re.I
        )
        if match:
            score += points
            findings.append(method.upper() + " authentication concern")

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try:
                    body += str(part.get_content())
                except Exception:
                    pass
    else:
        try:
            body = str(msg.get_content())
        except Exception:
            pass

    if any(word in body.lower() for word in URGENT_WORDS):
        score += 15
        findings.append("Urgent language detected")

    urls = re.findall(r'https?://[^\s<>"\']+', body)

    for url in urls:
        domain = (urlparse(url).hostname or "").lower()
        if domain.endswith((".invalid", ".xyz", ".top", ".click")):
            score += 25
            findings.append("Suspicious URL: " + domain)

    if any(part.get_filename() for part in msg.walk()):
        score += 10
        findings.append("Attachment detected")

    score = min(score, 100)
    risk = "High" if score >= 60 else "Medium" if score >= 30 else "Low"

    report = [
        "EMAIL SECURITY AUDIT REPORT",
        "=" * 35,
        "Subject: " + str(msg.get("Subject", "")),
        "From: " + str(msg.get("From", "")),
        "Risk Score: " + str(score) + "/100",
        "Risk Level: " + risk,
        "",
        "FINDINGS:"
    ]

    report.extend(findings or ["No indicators detected"])
    report.append("\nNote: Heuristic analysis only. A low score does not prove safety.")

    with open("email_security_audit.txt", "w", encoding="utf-8") as file:
        file.write("\n".join(report))

    print("Email audit saved successfully!")


parser = argparse.ArgumentParser()
group = parser.add_mutually_exclusive_group(required=True)
group.add_argument("--csv", help="Analyze CSV dataset")
group.add_argument("--eml", help="Analyze raw email file")

args = parser.parse_args()

if args.csv:
    analyze_csv(args.csv)
else:
    analyze_eml(args.eml)

import csv
import re

URGENT_WORDS = [
    "immediately", "account suspended", "urgent", "final warning",
    "action required", "expires today", "right away"
]

SENSITIVE_REQUESTS = [
    "password", "otp", "bank details", "pin"
]

ATTACHMENT_HINTS = [
    "attached", "attachment", ".zip", ".exe"
]

SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly")
TYPOSQUAT_PATTERNS = ("paypa1", "micros0ft", "g00gle", "amaz0n", "arnazon")

def analyze_email(subject: str, body: str):
    text = f"{subject} {body}".lower()
    score = 0
    reasons = []

    # 1. Check for urgent words
    found_urgent = [w for w in URGENT_WORDS if w in text]
    if found_urgent:
        score += 2
        reasons.append(f"Urgent language detected ({', '.join(found_urgent)})")

    # 2. Check for requests for passwords, OTPs, or bank details
    found_sensitive = [s for s in SENSITIVE_REQUESTS if s in text]
    if found_sensitive:
        score += 3
        reasons.append(f"Requests sensitive credentials ({', '.join(found_sensitive)})")

    # 3. Check for suspicious attachment mentions
    found_attach = [a for a in ATTACHMENT_HINTS if a in text]
    if found_attach:
        score += 2
        reasons.append(f"Mentions potentially risky attachment ({', '.join(found_attach)})")

    # 4. Extract links using regular expression
    urls = re.findall(r"https?://[^\s\"']+", f"{subject} {body}")
    for url in urls:
        domain = re.sub(r"^https?://", "", url).split("/")[0].lower()

        # Shortened links
        if any(short in domain for short in SHORTENERS):
            score += 2
            reasons.append(f"Contains shortened URL ({url})")

        # Raw IP address links
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$", domain):
            score += 3
            reasons.append(f"Uses raw IP address in URL ({url})")

        # Imitated / typosquatted brand domains
        if any(fake in domain for fake in TYPOSQUAT_PATTERNS):
            score += 3
            reasons.append(f"Imitates known brand domain ({domain})")

    # 5. Assign risk label
    if score >= 5:
        label = "High"
    elif score >= 2:
        label = "Medium"
    else:
        label = "Low"

    return label, score, reasons

def main():
    print("=== Phishing & Suspicious Email Analyzer ===\n")
    with open("sample_emails.csv", mode="r", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        for row in reader:
            label, score, reasons = analyze_email(row["subject"], row["body"])
            print(f"Email #{row['id']} | Expected: {row['expected_label']} | Predicted: {label} (Score: {score})")
            if reasons:
                for r in reasons:
                    print(f"   - {r}")
            else:
                print("   - No warning signs detected.")
            print()

if __name__ == "__main__":
    main()

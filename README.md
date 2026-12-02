import re
from urllib.parse import urlparse

URGENT_KEYWORDS = [
    "urgent", "immediately", "action required", "account suspended",
    "verify your account", "within 24 hours", "final warning",
    "unauthorized login", "limited time", "act now", "security alert"
]

SENSITIVE_PROMPTS = [
    "password", "pin", "otp", "one-time password", "credit card",
    "debit card", "cvv", "social security", "ssn", "bank account",
    "login credentials", "confirm your identity", "update payment"
]

SUSPICIOUS_DOMAINS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"
]


def analyze_email(email_text: str) -> dict:
    """
    Scans email content for phishing indicators:
    1. Urgent or threatening language
    2. Suspicious, shortened, or raw-IP links
    3. Requests for sensitive personal or financial information
    """
    risk_score = 0
    flags = []
    lower_text = email_text.lower()

    # 1. Check for Urgent / Pressure Tactics
    matched_urgency = [word for word in URGENT_KEYWORDS if word in lower_text]
    if matched_urgency:
        risk_score += 2
        flags.append(f"Urgent/threatening language detected: {', '.join(matched_urgency)}")

    # 2. Check for Sensitive Data Prompts
    matched_sensitive = [term for term in SENSITIVE_PROMPTS if term in lower_text]
    if matched_sensitive:
        risk_score += 3
        flags.append(f"Requests sensitive information: {', '.join(matched_sensitive)}")

    # 3. Extract and Inspect Links
    urls = re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", email_text)
    if urls:
        for url in urls:
            normalized_url = url if url.startswith("http") else f"http://{url}"
            parsed = urlparse(normalized_url)
            domain = parsed.netloc.lower()

            # Check for URL shorteners
            if any(shortener in domain for shortener in SUSPICIOUS_DOMAINS):
                risk_score += 2
                flags.append(f"Shortened/masked URL found: {url}")

            # Check for raw IP address instead of a domain name
            elif re.match(r"^\d{1,3}(\.\d{1,3}){3}", domain):
                risk_score += 3
                flags.append(f"Link points directly to an IP address: {url}")

            # Check for insecure HTTP links
            elif parsed.scheme == "http":
                risk_score += 1
                flags.append(f"Unencrypted HTTP link detected: {url}")

        # Flag if multiple links are embedded
        if len(urls) >= 3:
            risk_score += 1
            flags.append(f"High number of embedded links ({len(urls)} found).")

    # Classify Overall Risk Level
    if risk_score == 0:
        risk_level = "LOW RISK (Likely Safe)"
    elif risk_score <= 3:
        risk_level = "MODERATE RISK (Exercise Caution)"
    else:
        risk_level = "HIGH RISK (Potential Phishing / Unsafe)"

    return {
        "risk_level": risk_level,
        "risk_score": risk_score,
        "flags": flags
    }


def main():
    print("=== Email Risk Analyzer ===")
    print("Paste the email content below (press Enter twice when finished):\n")

    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)

    email_content = "\n".join(lines).strip()
    if not email_content:
        print("Error: No email content provided.")
        return

    result = analyze_email(email_content)

    print("\n--- Scan Report ---")
    print(f"Risk Classification : {result['risk_level']}")
    print(f"Risk Score          : {result['risk_score']}")

    if result["flags"]:
        print("\nSuspicious Indicators Flagged:")
        for flag in result["flags"]:
            print(f" [!] {flag}")
    else:
        print("\nNo common phishing or high-risk patterns were detected.")


if __name__ == "__main__":
    main()

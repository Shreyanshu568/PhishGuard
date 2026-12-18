import re
import difflib
from urllib.parse import urlparse
import requests

TRUSTED_DOMAINS = [
    "google.com",
    "sbi.co.in",
    "icicibank.com",
    "hdfcbank.com",
    "amazon.in",
    "microsoft.com",
    "paypal.com",
    "github.com",
]

SUSPICIOUS_TLDS = [".xyz", ".top", ".click", ".zip", ".info", ".tk", ".ml"]

SHORTENER_DOMAINS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "rb.gy",
]

URGENCY_KEYWORDS = [
    "verify your account",
    "account suspended",
    "urgent action",
    "immediate action",
    "kyc expired",
    "update kyc",
    "click here immediately",
    "password expire",
    "claim your prize",
    "bank account blocked",
]


def expand_short_url(url, domain):
    if domain not in SHORTENER_DOMAINS:
        return url, False
    try:
        response = requests.head(url, allow_redirects=True, timeout=4)
        if response.url and response.url != url:
            return response.url, True
    except requests.RequestException:
        pass
    return url, False


def check_ip_address(domain):
    ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}$"
    if re.match(ip_pattern, domain):
        return True, 30, "URL uses a raw IP address instead of a domain name."
    return False, 0, None


def check_at_symbol(url):
    if "@" in url:
        return True, 25, "URL contains '@' symbol, which can hide the real destination."
    return False, 0, None


def check_suspicious_tld(domain):
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            return True, 20, f"Uses high-risk TLD '{tld}' commonly abused in phishing."
    return False, 0, None


def check_typosquatting(domain):
    clean_domain = domain.replace("www.", "")
    if clean_domain in TRUSTED_DOMAINS:
        return False, 0, None

    for trusted in TRUSTED_DOMAINS:
        similarity = difflib.SequenceMatcher(None, clean_domain, trusted).ratio()
        if similarity >= 0.78:
            return True, 35, f"Possible typosquatting: closely resembles '{trusted}'."
    return False, 0, None


def analyze_url(url):
    url = url.strip()
    markdown_match = re.match(r"^\[.*?\]\((https?://.*?)\)$", url)
    if markdown_match:
        url = markdown_match.group(1)

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    try:
        parsed = urlparse(url)
        raw_netloc = parsed.netloc.lower()
        domain = raw_netloc.split("@")[-1].split(":")[0]
    except ValueError:
        return {
            "url": url,
            "domain": "Invalid URL",
            "risk_score": 100,
            "verdict": "HIGH RISK (Malformed URL)",
            "mitre_attack": "T1566 - Phishing",
            "reasons": ["URL format is invalid or deliberately obfuscated."],
        }

    risk_score = 0
    reasons = []

    expanded_url, was_shortened = expand_short_url(url, domain)
    if was_shortened:
        risk_score += 15
        reasons.append(f"Shortened URL redirected to: {expanded_url}")
        url = expanded_url
        parsed = urlparse(url)
        domain = parsed.netloc.lower().split("@")[-1].split(":")[0]

    if parsed.scheme != "https":
        risk_score += 10
        reasons.append("Connection is not using HTTPS (unencrypted HTTP).")

    checks = [
        check_ip_address(domain),
        check_at_symbol(url),
        check_suspicious_tld(domain),
        check_typosquatting(domain),
    ]

    for flagged, points, message in checks:
        if flagged:
            risk_score += points
            reasons.append(message)

    risk_score = min(risk_score, 100)

    if risk_score >= 60:
        verdict = "HIGH RISK (Likely Phishing)"
    elif risk_score >= 30:
        verdict = "MEDIUM RISK (Suspicious)"
    else:
        verdict = "LOW RISK (Looks Safe)"

    return {
        "url": url,
        "domain": domain,
        "risk_score": risk_score,
        "verdict": verdict,
        "mitre_attack": "T1566 - Phishing" if risk_score >= 30 else "None",
        "reasons": reasons,
    }


def analyze_message(text):
    lower_text = text.lower()
    risk_score = 0
    reasons = []

    matched_keywords = [kw for kw in URGENCY_KEYWORDS if kw in lower_text]
    if matched_keywords:
        points = min(len(matched_keywords) * 20, 60)
        risk_score += points
        reasons.append(
            f"Social engineering urgency phrases found: {', '.join(matched_keywords)}."
        )

    found_urls = re.findall(r"https?://[^\s]+", text)
    url_reports = []
    for link in found_urls:
        report = analyze_url(link)
        url_reports.append(report)
        if report["risk_score"] > 0:
            risk_score += min(report["risk_score"], 50)
            reasons.append(
                f"Embedded URL flagged ({report['risk_score']}/100): {link}"
            )

    risk_score = min(risk_score, 100)

    if risk_score >= 60:
        verdict = "HIGH RISK (Likely Phishing)"
    elif risk_score >= 30:
        verdict = "MEDIUM RISK (Suspicious)"
    else:
        verdict = "LOW RISK (Looks Safe)"

    return {
        "risk_score": risk_score,
        "verdict": verdict,
        "mitre_attack": "T1566 - Phishing" if risk_score >= 30 else "None",
        "reasons": reasons,
        "urls_found": len(found_urls),
    } 
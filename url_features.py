from urllib.parse import urlparse
import re

SUSPICIOUS_WORDS = ("login", "verify", "update", "secure", "account", "bank",
                    "wallet", "password", "confirm", "gift", "prize", "free")

def extract_features(raw_url: str) -> dict:
    value = raw_url.strip()
    candidate = value if "://" in value else "http://" + value
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    return {
        "url_length": len(value),
        "hostname_length": len(host),
        "path_length": len(path),
        "num_dots": host.count("."),
        "num_hyphens": host.count("-"),
        "num_digits": sum(ch.isdigit() for ch in value),
        "has_https": int(parsed.scheme.lower() == "https"),
        "has_ip": int(bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))),
        "has_at": int("@" in value),
        "has_punycode": int("xn--" in host),
        "num_subdomains": max(0, len(host.split(".")) - 2),
        "suspicious_word_count": sum(word in value.lower() for word in SUSPICIOUS_WORDS),
        "query_length": len(query),
    }

def explain_url(raw_url: str, features: dict) -> list[str]:
    reasons = []
    if features["has_ip"]: reasons.append("The hostname is an IP address rather than a typical domain name.")
    if features["has_at"]: reasons.append("The URL contains an '@' character, which can make links confusing.")
    if features["has_punycode"]: reasons.append("The domain contains punycode; inspect it carefully for lookalike characters.")
    if features["num_subdomains"] >= 3: reasons.append("The URL has several subdomain levels.")
    if features["suspicious_word_count"]: reasons.append("It contains words commonly used in urgent account or verification messages.")
    if features["has_https"] == 0: reasons.append("It does not use HTTPS. This is a caution signal, not proof of phishing.")
    if not reasons: reasons.append("No listed heuristic stood out; that does not establish that the website is safe.")
    return reasons

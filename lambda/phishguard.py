"""PhishGuard URL risk scoring: transparent heuristic baseline (stdlib only).
Returns a 0-100 score, a label and the human-readable reasons. This is a rule-based baseline,
not a trained model: validate it on a labelled dataset before quoting accuracy."""
import ipaddress
import json
import math
import os
import re
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "work", "support", "rest"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"}
BRANDS = ["paypal", "microsoft", "apple", "google", "amazon", "facebook", "instagram", "netflix", "bank", "binance", "metamask", "dhl", "fedex"]
KEYWORDS = ["login", "signin", "verify", "update", "secure", "account", "password", "confirm", "wallet", "billing", "suspend", "unlock"]


def entropy(s):
    if not s:
        return 0.0
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s))


def registered_domain(host):
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "edu") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def analyze(url):
    reasons, score = [], 0
    u = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "http://" + u
    p = urlparse(u)
    host = (p.hostname or "").lower()
    if not host:
        return {"url": url, "score": 0, "label": "invalid", "reasons": ["could not parse a host name"]}

    def add(points, why):
        nonlocal score
        score += points
        reasons.append(why)

    try:
        ipaddress.ip_address(host)
        add(30, "host is a raw IP address")
    except ValueError:
        pass
    if p.scheme != "https":
        add(10, "no HTTPS")
    if "@" in p.netloc:
        add(25, "'@' in the address hides the real host")
    if host.startswith("xn--") or ".xn--" in host:
        add(20, "punycode (look-alike characters) in domain")
    dom = registered_domain(host)
    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        add(12, f"top-level domain .{tld} is frequently abused")
    if host in SHORTENERS:
        add(10, "link shortener hides the destination")
    sub = host[: -len(dom)].rstrip(".") if host.endswith(dom) else ""
    if sub.count(".") >= 2:
        add(10, "many subdomain levels")
    if host.count("-") >= 3:
        add(8, "many hyphens in host")
    label = dom.split(".")[0]
    for b in BRANDS:
        if b in sub or (b in label and label != b):
            add(25, f"brand name '{b}' used on a domain that is not the brand's own")
            break
    kw = [k for k in KEYWORDS if k in (p.path + "?" + p.query).lower() or k in host]
    if kw:
        add(min(15, 5 * len(kw)), "sensitive keywords: " + ", ".join(kw[:4]))
    if len(u) > 100:
        add(8, "very long URL")
    if entropy(label) > 3.6 and len(label) >= 10:
        add(12, "random-looking domain name")
    if re.search(r"\d{4,}", label):
        add(6, "many digits in domain")
    score = min(100, score)
    lab = "phishing_likely" if score >= 60 else "suspicious" if score >= 30 else "low_risk"
    return {"url": url, "host": host, "score": score, "label": lab, "reasons": reasons or ["no heuristic fired"]}


def _resp(code, body):
    return {"statusCode": code, "headers": {"content-type": "application/json", "access-control-allow-origin": "*"}, "body": json.dumps(body)}


def handler(event, context=None):
    token = os.environ.get("API_TOKEN", "")
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    if token and headers.get("x-api-token") != token:
        return _resp(401, {"error": "unauthorized"})
    try:
        body = json.loads(event.get("body") or "{}")
    except ValueError:
        return _resp(400, {"error": "invalid JSON"})
    urls = body.get("urls") or ([body["url"]] if body.get("url") else [])
    if not urls or not isinstance(urls, list) or len(urls) > 20 or not all(isinstance(x, str) and len(x) <= 2048 for x in urls):
        return _resp(400, {"error": "send {\"url\": \"...\"} or {\"urls\": [up to 20 strings, max 2048 chars each]}"})
    return _resp(200, {"results": [analyze(x) for x in urls]})

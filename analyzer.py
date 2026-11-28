"""Core logic for the Email Risk Analyzer (standard library only)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html import unescape
from pathlib import Path
from urllib.parse import urlparse


# --------------------------------------------------------------------------
# Rule data - edit these lists to tune the detector
# --------------------------------------------------------------------------
def _phrase_regex(phrases):
    """Whole-word/phrase match, so 'pin' does not match 'shipping'."""
    return re.compile(r"\b(?:" + "|".join(re.escape(p) for p in phrases) + r")\b",
                      re.IGNORECASE)


KEYWORD_RULES = [
    # (finding name, points, compiled regex)
    ("Urgent or threatening language", 1, _phrase_regex([
        "urgent", "immediately", "act now", "asap", "final warning",
        "account will be closed", "account will be suspended", "within 24 hours"])),
    ("Request for sensitive information", 3, _phrase_regex([
        "password", "otp", "one time password", "credit card", "debit card",
        "bank account", "cvv", "pin", "social security", "aadhaar", "pan card"])),
    ("Financial / payment request", 2, _phrase_regex([
        "send money", "payment", "transfer money", "gift card", "wire transfer",
        "bitcoin", "crypto", "upi"])),
    ("Account-verification pressure", 2, _phrase_regex([
        "verify your account", "confirm your identity", "unusual activity",
        "suspicious activity", "account suspended", "login attempt", "update your details"])),
    ("Prize / lottery bait", 2, _phrase_regex([
        "you have won", "lottery", "claim your prize", "congratulations you"])),
    ("Generic greeting", 1, _phrase_regex([
        "dear customer", "dear user", "dear sir/madam", "dear account holder"])),
]

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy"}
SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".tk", ".ml", ".gq", ".cf", ".work", ".zip", ".country")

# brand keyword -> domains that are genuinely theirs
BRAND_DOMAINS = {
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com", "media-amazon.com"],
    "google": ["google.com", "google.co.in", "googleapis.com", "gstatic.com",
              "googleusercontent.com", "gmail.com", "youtube.com", "withgoogle.com", "g.co"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "office365.com",
                  "outlook.com", "microsoftonline.com"],
    "apple": ["apple.com", "icloud.com"],
    "netflix": ["netflix.com"],
    "paytm": ["paytm.com"],
    "hdfc": ["hdfcbank.com", "hdfcbank.net"],
    "icici": ["icicibank.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
}

RISKY_EXTENSIONS = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".jar", ".msi",
                    ".iso", ".lnk", ".docm", ".xlsm", ".html", ".htm"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z"}

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')]+", re.IGNORECASE)
ANCHOR_RE = re.compile(r"<a\s[^>]*?href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>",
                       re.IGNORECASE | re.DOTALL)

HIGH_THRESHOLD = 7
MEDIUM_THRESHOLD = 3


# --------------------------------------------------------------------------
# Data classes
# --------------------------------------------------------------------------
@dataclass
class Finding:
    message: str
    points: int
    evidence: str = ""


@dataclass
class AnalysisResult:
    score: int
    level: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "level": self.level,
            "findings": [vars(f) for f in self.findings],
        }


def risk_level(score: int) -> str:
    if score >= HIGH_THRESHOLD:
        return "HIGH"
    if score >= MEDIUM_THRESHOLD:
        return "MEDIUM"
    return "LOW"


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def html_to_text(html: str) -> str:
    html = re.sub(r"<(script|style).*?>.*?</\1>", " ", html, flags=re.I | re.S)
    return unescape(re.sub(r"<[^>]+>", " ", html))


def _host(url: str) -> str:
    return (urlparse(url if "://" in url else "http://" + url).hostname or "").lower()


def _domain_of_address(value: str) -> str:
    addr = parseaddr(value)[1]
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


# --------------------------------------------------------------------------
# Individual checks
# --------------------------------------------------------------------------
def _check_url(url: str) -> list[Finding]:
    out = []
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()

    if url.lower().startswith("http://"):
        out.append(Finding("Unencrypted (http) link", 1, url))
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        out.append(Finding("Link uses a raw IP address", 3, url))
    if host in SHORTENERS:
        out.append(Finding("URL shortener hides the real destination", 2, url))
    if host.endswith(SUSPICIOUS_TLDS):
        out.append(Finding("Link uses a high-abuse domain ending", 2, host))
    if "@" in parsed.netloc:
        out.append(Finding("Link contains '@' trick", 2, url))
    if "xn--" in host:
        out.append(Finding("Punycode (possible look-alike characters) in domain", 2, host))
    for brand, legit in BRAND_DOMAINS.items():
        if brand in host and not any(host == d or host.endswith("." + d) for d in legit):
            out.append(Finding("Possible look-alike of a known brand", 3,
                               f"{host} imitates {brand}"))
            break
    return out


def _check_links(text: str, raw: str) -> list[Finding]:
    urls = {u.rstrip(".,;:!?)") for u in URL_RE.findall(text)}
    anchors = ANCHOR_RE.findall(raw)
    urls.update(href for href, _ in anchors)
    if not urls:
        return []

    findings = [Finding("Contains link(s)", 1, f"{len(urls)} link(s) - verify before clicking")]
    for url in sorted(urls):
        findings += _check_url(url)

    for href, label in anchors:
        shown = URL_RE.search(re.sub(r"<[^>]+>", " ", label))
        if shown and _host(shown.group(0)) != _host(href):
            findings.append(Finding("Link text does not match its real destination", 3,
                                    f"shows {shown.group(0)} but goes to {href}"))
    return findings


def _check_headers(headers: dict) -> list[Finding]:
    out = []
    from_dom = _domain_of_address(headers.get("From", ""))
    reply_dom = _domain_of_address(headers.get("Reply-To", ""))
    if from_dom and reply_dom and from_dom != reply_dom:
        out.append(Finding("Reply-To domain differs from sender domain", 2,
                           f"From @{from_dom} / Reply-To @{reply_dom}"))
    auth = headers.get("Authentication-Results", "")
    failed = re.findall(r"\b(spf|dkim|dmarc)=(fail|softfail)", auth, re.I)
    if failed:
        out.append(Finding("Sender authentication failed", 3,
                           ", ".join(f"{a}={b}" for a, b in failed)))
    return out


def _check_attachments(names) -> list[Finding]:
    out = []
    for name in names:
        ext = Path(name).suffix.lower()
        if ext in RISKY_EXTENSIONS:
            out.append(Finding("Risky attachment type", 3, name))
        elif ext in ARCHIVE_EXTENSIONS:
            out.append(Finding("Archive attachment (can hide malware)", 1, name))
    return out


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------
def analyze(text: str, html: str = "", headers: dict | None = None,
            attachments=()) -> AnalysisResult:
    plain = f"{text}\n{html_to_text(html)}" if html else text
    findings: list[Finding] = []

    for name, points, rx in KEYWORD_RULES:
        hits = {m.group(0).lower() for m in rx.finditer(plain)}
        if hits:
            findings.append(Finding(name, points, ", ".join(sorted(hits))))

    findings += _check_links(plain, f"{text}\n{html}")
    findings += _check_headers(headers or {})
    findings += _check_attachments(attachments)

    # remove exact duplicates so the same problem is not counted twice
    seen, unique = set(), []
    for f in findings:
        key = (f.message, f.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    findings = unique

    score = sum(f.points for f in findings)
    return AnalysisResult(score, risk_level(score), findings)


def analyze_eml(path: str | Path) -> AnalysisResult:
    """Analyze a saved .eml file (in Gmail: ⋮ > Download message)."""
    with open(path, "rb") as fh:
        msg = BytesParser(policy=policy.default).parse(fh)

    body = msg.get_body(preferencelist=("plain",))
    html = msg.get_body(preferencelist=("html",))
    attachments = [p.get_filename() for p in msg.iter_attachments() if p.get_filename()]
    headers = {k: str(msg.get(k, "")) for k in ("From", "Reply-To", "Authentication-Results")}

    return analyze(body.get_content() if body else "",
                   html.get_content() if html else "",
                   headers, attachments)

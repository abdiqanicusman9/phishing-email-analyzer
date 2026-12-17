"""Core analysis logic for the phishing email analyzer.

Parses a raw .eml message and runs three groups of checks:
  * header checks   - sender identity, Reply-To / Return-Path mismatches, hops
  * auth checks     - SPF, DKIM and DMARC results (from Authentication-Results,
                      plus optional live DNS lookups when dnspython is installed)
  * link checks     - suspicious URLs in the text and HTML bodies

Every finding carries a severity weight; the weights add up to a risk score.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, asdict
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

SEVERITY_WEIGHT = {"info": 0, "low": 5, "medium": 15, "high": 30}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
}
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf",
    "ga", "work", "support", "rest", "fit", "loan", "cam",
}
URGENT_PHRASES = [
    "verify your account", "account suspended", "urgent action", "act now",
    "confirm your password", "unusual sign-in", "unusual activity",
    "your account will be closed", "update your payment", "click here immediately",
    "within 24 hours", "login to restore", "security alert",
]
COMMON_BRANDS = [
    "paypal", "microsoft", "apple", "amazon", "netflix", "google", "facebook",
    "instagram", "dhl", "fedex", "bank", "office365", "outlook", "docusign",
]

URL_RE = re.compile(r"""(?i)\b((?:https?://|www\.)[^\s<>"'()]+)""")


@dataclass
class Finding:
    category: str
    severity: str
    message: str

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT[self.severity]


@dataclass
class Report:
    subject: str = ""
    from_address: str = ""
    from_display: str = ""
    reply_to: str = ""
    return_path: str = ""
    auth: dict = field(default_factory=dict)
    links: list = field(default_factory=list)
    findings: list = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(f.weight for f in self.findings))

    @property
    def verdict(self) -> str:
        if self.score >= 60:
            return "LIKELY PHISHING"
        if self.score >= 30:
            return "SUSPICIOUS"
        return "PROBABLY SAFE"

    def add(self, category: str, severity: str, message: str) -> None:
        self.findings.append(Finding(category, severity, message))

    def to_dict(self) -> dict:
        data = asdict(self)
        data["score"] = self.score
        data["verdict"] = self.verdict
        return data


# --------------------------------------------------------------------------- helpers

def domain_of(address: str) -> str:
    _, addr = parseaddr(address or "")
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


def base_domain(domain: str) -> str:
    """Rough registrable domain (last two labels). Good enough for comparisons."""
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "ac", "gov"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class _LinkExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []  # (href, visible text)
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.links.append((self._href.strip(), "".join(self._text).strip()))
            self._href = None


def _bodies(msg: EmailMessage) -> tuple[str, str]:
    text, html = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:  # broken encodings shouldn't kill the analysis
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", "replace")
        if ctype == "text/plain":
            text.append(content)
        elif ctype == "text/html":
            html.append(content)
    return "\n".join(text), "\n".join(html)


# --------------------------------------------------------------------------- checks

def check_headers(msg: EmailMessage, report: Report) -> None:
    display, addr = parseaddr(str(msg.get("From", "")))
    report.from_display, report.from_address = display, addr
    report.reply_to = str(msg.get("Reply-To", "") or "")
    report.return_path = str(msg.get("Return-Path", "") or "")
    report.subject = str(msg.get("Subject", "") or "")

    from_dom = domain_of(addr)
    if not from_dom:
        report.add("headers", "high", "From header has no valid email address")
        return

    if report.reply_to:
        rt_dom = domain_of(report.reply_to)
        if rt_dom and base_domain(rt_dom) != base_domain(from_dom):
            report.add("headers", "medium",
                       f"Reply-To domain ({rt_dom}) differs from From domain ({from_dom})")

    if report.return_path:
        rp_dom = domain_of(report.return_path)
        if rp_dom and base_domain(rp_dom) != base_domain(from_dom):
            report.add("headers", "low",
                       f"Return-Path domain ({rp_dom}) differs from From domain ({from_dom})")

    # Display name pretending to be an address or brand on another domain
    if display:
        shown = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", display)
        if shown and base_domain(shown.group(1)) != base_domain(from_dom):
            report.add("headers", "high",
                       f"Display name shows address on {shown.group(1)} but real sender is {from_dom}")
        for brand in COMMON_BRANDS:
            if brand in display.lower() and brand not in from_dom:
                report.add("headers", "medium",
                           f"Display name mentions '{brand}' but sender domain is {from_dom}")
                break

    if re.search(r"\d{4,}", from_dom.split(".")[0]) or from_dom.count("-") >= 3:
        report.add("headers", "low", f"Sender domain looks auto-generated: {from_dom}")

    hops = msg.get_all("Received", []) or []
    if not hops:
        report.add("headers", "low", "No Received headers (message may be hand-crafted)")

    subject = report.subject.lower()
    body_text, _ = _bodies(msg)
    haystack = subject + " " + body_text.lower()
    hits = [p for p in URGENT_PHRASES if p in haystack]
    if hits:
        sev = "medium" if len(hits) >= 2 else "low"
        report.add("content", sev, "Urgent / pressure language: " + ", ".join(hits[:4]))


_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)


def check_auth(msg: EmailMessage, report: Report, dns_lookup: bool = False) -> None:
    results: dict[str, str] = {}
    for header in (msg.get_all("Authentication-Results", []) or []):
        for mech, value in _AUTH_RE.findall(str(header)):
            results.setdefault(mech.lower(), value.lower())
    for header in (msg.get_all("Received-SPF", []) or []):
        word = str(header).strip().split(" ", 1)[0].lower()
        results.setdefault("spf", word)

    if "dkim" not in results:
        results["dkim"] = "present-unverified" if msg.get("DKIM-Signature") else "none"

    for mech in ("spf", "dkim", "dmarc"):
        value = results.get(mech, "none")
        results[mech] = value
        if value in {"fail", "permerror"}:
            report.add("auth", "high", f"{mech.upper()} {value}")
        elif value in {"softfail", "temperror"}:
            report.add("auth", "medium", f"{mech.upper()} {value}")
        elif value in {"none", "neutral"}:
            report.add("auth", "low", f"{mech.upper()} result: {value}")

    from_dom = domain_of(report.from_address)
    if dns_lookup and from_dom:
        results.update(_dns_records(from_dom, report))
    report.auth = results


def _dns_records(domain: str, report: Report) -> dict:
    """Look up the sender domain's published SPF and DMARC policy."""
    try:
        import dns.resolver  # type: ignore
    except ImportError:
        report.add("auth", "info", "dnspython not installed; skipped live DNS lookups")
        return {}

    out: dict[str, str] = {}

    def txt(name: str) -> list[str]:
        try:
            answers = dns.resolver.resolve(name, "TXT", lifetime=5)
            return [b"".join(r.strings).decode("utf-8", "replace") for r in answers]
        except Exception:
            return []

    spf = [r for r in txt(domain) if r.lower().startswith("v=spf1")]
    out["spf_record"] = spf[0] if spf else "missing"
    if not spf:
        report.add("auth", "medium", f"{domain} publishes no SPF record")
    elif spf[0].rstrip().endswith("+all"):
        report.add("auth", "high", f"{domain} SPF ends in +all (anyone may send)")

    dmarc = [r for r in txt("_dmarc." + domain) if r.lower().startswith("v=dmarc1")]
    out["dmarc_record"] = dmarc[0] if dmarc else "missing"
    if not dmarc:
        report.add("auth", "medium", f"{domain} publishes no DMARC record")
    elif re.search(r"\bp=none\b", dmarc[0], re.I):
        report.add("auth", "low", f"{domain} DMARC policy is p=none (monitor only)")
    return out


def _analyze_url(url: str, shown_text: str, report: Report) -> dict:
    full = url if re.match(r"(?i)^[a-z][a-z0-9+.-]*:", url) else "http://" + url
    parsed = urlparse(full)
    host = (parsed.hostname or "").lower()
    issues: list[str] = []

    def flag(sev: str, msg: str) -> None:
        issues.append(msg)
        report.add("links", sev, f"{msg}: {url[:120]}")

    if parsed.scheme in {"javascript", "data"}:
        flag("high", f"{parsed.scheme}: link")
    if host:
        try:
            ipaddress.ip_address(host.strip("[]"))
            flag("high", "Link uses a raw IP address")
        except ValueError:
            pass
        if "xn--" in host:
            flag("high", "Punycode domain (possible look-alike)")
        if host in URL_SHORTENERS:
            flag("medium", "URL shortener hides the real destination")
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            flag("low", f"Uncommon TLD .{host.rsplit('.', 1)[-1]}")
        if host.count(".") >= 4:
            flag("low", "Many subdomains")
        for brand in COMMON_BRANDS:
            if brand in host and brand not in base_domain(host):
                flag("high", f"Brand '{brand}' used in subdomain of {base_domain(host)}")
                break
    if "@" in parsed.netloc:
        flag("high", "'@' in URL hides the real host")
    if parsed.scheme == "http":
        flag("low", "Unencrypted http link")

    # Visible text shows one domain, href goes to another
    shown = URL_RE.search(shown_text or "")
    if shown and host:
        shown_url = shown.group(1)
        shown_host = (urlparse(shown_url if "://" in shown_url else "http://" + shown_url).hostname or "").lower()
        if shown_host and base_domain(shown_host) != base_domain(host):
            flag("high", f"Link text shows {shown_host} but points to {host}")

    return {"url": url, "text": shown_text, "host": host, "issues": issues}


def check_links(msg: EmailMessage, report: Report) -> None:
    text, html = _bodies(msg)
    seen: set[str] = set()

    if html:
        parser = _LinkExtractor()
        parser.feed(html)
        for href, shown in parser.links:
            if href and not href.startswith(("mailto:", "#", "tel:")) and href not in seen:
                seen.add(href)
                report.links.append(_analyze_url(href, shown, report))

    for url in URL_RE.findall(text):
        url = url.rstrip(".,;:!?")
        if url not in seen:
            seen.add(url)
            report.links.append(_analyze_url(url, "", report))

    for part in msg.walk():
        name = (part.get_filename() or "").lower()
        if name and re.search(r"\.(exe|scr|js|vbs|bat|cmd|iso|img|hta|lnk|docm|xlsm)$", name):
            report.add("attachments", "high", f"Risky attachment type: {name}")
        elif name and re.search(r"\.(zip|rar|7z|html?)$", name):
            report.add("attachments", "medium", f"Attachment often used to deliver malware: {name}")


# --------------------------------------------------------------------------- entry points

def parse_message(raw: bytes) -> EmailMessage:
    return BytesParser(policy=policy.default).parsebytes(raw)


def analyze_bytes(raw: bytes, dns_lookup: bool = False) -> Report:
    msg = parse_message(raw)
    report = Report()
    check_headers(msg, report)
    check_auth(msg, report, dns_lookup=dns_lookup)
    check_links(msg, report)
    return report


def analyze_file(path: str, dns_lookup: bool = False) -> Report:
    with open(path, "rb") as fh:
        return analyze_bytes(fh.read(), dns_lookup=dns_lookup)

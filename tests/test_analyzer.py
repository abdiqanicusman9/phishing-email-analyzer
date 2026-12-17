from pathlib import Path

from phish_analyzer import analyze_bytes, analyze_file
from phish_analyzer.analyzer import base_domain
from phish_analyzer.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def messages(report, category=None):
    return [f.message for f in report.findings if category is None or f.category == category]


def test_phishing_sample_is_flagged():
    report = analyze_file(str(SAMPLES / "phishing_paypal.eml"))
    assert report.verdict == "LIKELY PHISHING"
    assert report.auth["spf"] == "fail"
    assert report.auth["dmarc"] == "fail"
    joined = " ".join(messages(report))
    assert "Reply-To domain" in joined
    assert "Display name shows address" in joined
    assert "raw IP address" in joined
    assert "Link text shows www.paypal.com" in joined
    assert "URL shortener" in joined
    assert "Brand 'paypal' used in subdomain" in joined


def test_legit_sample_is_safe():
    report = analyze_file(str(SAMPLES / "legit_newsletter.eml"))
    assert report.verdict == "PROBABLY SAFE"
    assert report.auth == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert not [f for f in report.findings if f.severity in ("medium", "high")]


def test_risky_attachment():
    raw = (
        b"From: a@example.com\r\nTo: b@example.com\r\nSubject: invoice\r\n"
        b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=X\r\n\r\n"
        b"--X\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n"
        b"--X\r\nContent-Type: application/octet-stream\r\n"
        b"Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n\r\nMZ\r\n--X--\r\n"
    )
    report = analyze_bytes(raw)
    assert any("invoice.pdf.exe" in m for m in messages(report, "attachments"))


def test_punycode_and_at_sign_links():
    raw = (
        b"From: a@example.com\r\nSubject: hi\r\nContent-Type: text/plain\r\n\r\n"
        b"visit https://xn--pple-43d.com/login and https://example.com@evil.test/x\r\n"
    )
    joined = " ".join(messages(analyze_bytes(raw), "links"))
    assert "Punycode" in joined
    assert "'@' in URL" in joined


def test_base_domain():
    assert base_domain("mail.google.com") == "google.com"
    assert base_domain("www.bbc.co.uk") == "bbc.co.uk"


def test_cli_exit_codes(capsys):
    assert main([str(SAMPLES / "phishing_paypal.eml"), "--json"]) == 1
    assert '"verdict": "LIKELY PHISHING"' in capsys.readouterr().out
    assert main([str(SAMPLES / "legit_newsletter.eml"), "--no-color"]) == 0

# Phishing Email Analyzer

A command-line tool that inspects raw email files (`.eml`) and reports signs of
phishing: spoofed senders, failed SPF/DKIM/DMARC checks, deceptive links and
dangerous attachments. Each finding has a severity, and together they produce a
**risk score from 0 to 100** and a verdict.

Pure Python standard library. No API keys, nothing is uploaded anywhere.

![tests](https://github.com/abdiqanicusman9/phishing-email-analyzer/actions/workflows/tests.yml/badge.svg)

### A phishing email: 100/100, likely phishing

![Analyzer flagging a fake PayPal phishing email](docs/phishing-result.png)

### A real newsletter: 0/100, probably safe

![Analyzer passing a legitimate email](docs/safe-result.png)

## What it checks

| Area | Checks |
|---|---|
| **Headers** | Reply-To and Return-Path domains that differ from From; display names that fake an address or brand (`"PayPal <service@paypal.com>" <x@evil.com>`); auto-generated looking sender domains; missing `Received` hops |
| **Authentication** | SPF, DKIM and DMARC results from `Authentication-Results` / `Received-SPF`. With `--dns`, also looks up the sender's published SPF and DMARC records (missing record, `+all`, `p=none`) |
| **Links** | Raw IP hosts, punycode look-alikes (`xn--`), URL shorteners, `@` tricks, brand names in subdomains (`paypal.com.evil.xyz`), link text that shows one domain but points to another, `javascript:`/`data:` links, plain `http`, uncommon TLDs |
| **Attachments** | Executable and macro types (`.exe`, `.js`, `.iso`, `.docm` ...) and archive or HTML attachments |
| **Content** | Urgent or pressure phrases ("verify your account", "within 24 hours") |

### Scoring

| Severity | Points |
|---|---|
| high | 30 |
| medium | 15 |
| low | 5 |

Score is capped at 100. **60+** = likely phishing, **30â€“59** = suspicious, below 30 = probably safe.

## Install

Requires Python 3.9+.

```bash
git clone https://github.com/abdiqanicusman9/phishing-email-analyzer.git
cd phishing-email-analyzer
pip install -e .            # basic
pip install -e ".[dns]"     # with live SPF/DMARC lookups
```

## Usage

```bash
phish-analyzer samples/phishing_paypal.eml
phish-analyzer suspicious.eml --dns          # include DNS record checks
phish-analyzer *.eml --json > report.json    # machine-readable output
python -m phish_analyzer mail.eml            # works without installing
```

The exit code is `1` when any file scores 60 or more, so you can use it in scripts.

**How to get an `.eml` file:** in Gmail open the message, â‹® â†’ *Download message*.
In Outlook, drag the message to a folder or use *File â†’ Save As*.
Thunderbird: *File â†’ Save As â†’ File*.

## Run the tests

```bash
pip install -e ".[dev]"
pytest
```

Tests run automatically on every push through GitHub Actions.

## How it works

1. `email.parser` turns the raw message into headers and MIME parts.
2. **Header checks** compare the registrable domain of From, Reply-To and Return-Path.
3. **Auth checks** read what the receiving mail server recorded about SPF
   (is the sending IP allowed?), DKIM (is the signature valid?) and DMARC
   (do they align with the From domain?).
4. **Link checks** pull every `<a href>` from HTML parts (keeping the visible text)
   and every URL from text parts, then test each against the rules above.
5. Findings are weighted and summed into the score.

## Limitations

- It trusts the `Authentication-Results` header your mail provider added. It does
  not re-verify DKIM signatures itself.
- Domain comparison uses a simple "last two labels" rule (with common `co.uk`-style
  exceptions), not the full Public Suffix List.
- It is a heuristic triage tool, not a replacement for a mail gateway. Always
  double-check before acting on its verdict.

## Project layout

```
phish_analyzer/
  analyzer.py   # all checks and scoring
  cli.py        # command-line interface
samples/        # one phishing and one legitimate example email
tests/          # pytest suite
```

## License

MIT

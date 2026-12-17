# Phishing Email Analyzer

A command-line tool that inspects raw email files (`.eml`) and reports signs of
phishing: spoofed senders, failed SPF/DKIM/DMARC checks, deceptive links and
dangerous attachments. Each finding has a severity, and together they produce a
**risk score from 0 to 100** and a verdict.

Pure Python standard library. No API keys, nothing is uploaded anywhere.

```
================================================================
File:     samples/phishing_paypal.eml
Subject:  Security Alert: Your account will be closed - verify your account
From:     PayPal Security <service@paypal.com> <alert@paypa1-security.com>
Reply-To: support-team@freemail-help.top
Auth:     SPF=fail  DKIM=none  DMARC=fail
Links:    3 found
----------------------------------------------------------------
  [HIGH  ] headers     Display name shows address on paypal.com but real sender is paypa1-security.com
  [HIGH  ] auth        SPF fail
  [HIGH  ] auth        DMARC fail
  [HIGH  ] links       Link uses a raw IP address: http://198.51.100.23/login.php
  [HIGH  ] links       Link text shows www.paypal.com but points to 198.51.100.23: ...
  [HIGH  ] links       Brand 'paypal' used in subdomain of account-check.xyz: ...
  [MEDIUM] headers     Reply-To domain (freemail-help.top) differs from From domain (paypa1-security.com)
  [MEDIUM] links       URL shortener hides the real destination: https://bit.ly/3xYz-paypal
  ...
----------------------------------------------------------------
Risk score: 100/100  ->  LIKELY PHISHING
```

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

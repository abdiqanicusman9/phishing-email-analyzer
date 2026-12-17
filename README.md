# phishing-email-analyzer

![tests](https://github.com/abdiqanicusman9/phishing-email-analyzer/actions/workflows/tests.yml/badge.svg)

A command-line tool that reads a saved email (`.eml`) and tells you how likely it is to be
phishing. It looks at who the email really came from, whether it passed SPF, DKIM and
DMARC, where its links actually go, and what's attached, then adds it all up into a score
from 0 to 100.

It only uses Python's standard library and never sends the email anywhere.

![a fake PayPal email scoring 100](docs/phishing-result.png)

## Why I built this

Most phishing advice is "check the sender and hover over links". I wanted to turn that
into actual checks: what does a spoofed sender look like in the headers, what does
`spf=fail` mean, how do attackers make a link look like paypal.com when it isn't. Writing
the rules was the best way I found to learn them.

## What it looks for

- **The sender.** A display name that pretends to be an address or a brand on another
  domain (`"PayPal <service@paypal.com>" <alert@paypa1-security.com>`), and Reply-To or
  Return-Path domains that don't match the From domain.
- **Authentication.** The SPF, DKIM and DMARC results your mail provider recorded. With
  `--dns` it also looks up the sender's own SPF and DMARC records (missing, `+all`, `p=none`).
- **Links.** Raw IP addresses, look-alike punycode domains, URL shorteners, the `@` trick,
  a brand name used as a subdomain (`paypal.com.account-check.xyz`), link text that shows
  one site but points to another, plain `http`, and odd top-level domains.
- **Attachments.** Executables and macro files (`.exe`, `.js`, `.iso`, `.docm` and so on),
  and archives or HTML files, which are often used to smuggle the real payload.
- **Wording.** Pressure phrases like "verify your account" or "within 24 hours".

Each finding is high (30 points), medium (15) or low (5). The total is capped at 100:
60 and up is likely phishing, 30 to 59 is suspicious, under 30 is probably fine.

## Running it

```bash
git clone https://github.com/abdiqanicusman9/phishing-email-analyzer.git
cd phishing-email-analyzer
pip install -e .                 # add ".[dns]" for the DNS lookups

python -m phish_analyzer samples/phishing_paypal.eml
python -m phish_analyzer suspicious.eml --dns
python -m phish_analyzer *.eml --json > report.json
```

It exits with code 1 if anything scores 60 or more, so it can be used in a script.

To get an `.eml` file: in Gmail open the message, then the three-dot menu, then
"Download message". In Outlook, use File, then Save As. On Windows, rename the file to
something short first; file names with emoji are a pain to type in PowerShell.

For comparison, a normal newsletter from my inbox:

![a real newsletter scoring 0](docs/safe-result.png)

## How it works

`email.parser` splits the message into headers and parts. The header checks compare the
registrable domain of From, Reply-To and Return-Path. The auth checks read the
`Authentication-Results` header. The link checks pull every `<a href>` from the HTML (keeping
the visible text, which is what makes the "shows one site, goes to another" check
possible) plus every URL in the plain text. Everything is in `phish_analyzer/analyzer.py`.

Tests: `pip install -e ".[dev]"` then `pytest`.

## Limits

It trusts the `Authentication-Results` header your provider added and doesn't re-verify
DKIM signatures. Domain comparison uses a simple last-two-labels rule (with `co.uk`-style
exceptions), not the full Public Suffix List. It's a triage tool: a high score means "look
closer", not proof.

MIT licence.

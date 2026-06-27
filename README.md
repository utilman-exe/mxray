# mxray

**A smart email-domain doctor — in pure Python.**

`mxray` X-rays a domain's email DNS and tells you, in plain language, whether it can **send and receive mail safely**: MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, and DNSSEC. It fingerprints your mail provider, catches the misconfigurations that quietly land you in spam or leave you open to spoofing, and hands back **copy-paste fixes** tailored to your setup.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3](https://img.shields.io/badge/python-3.6%2B-blue.svg)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen.svg)

---

## Why

Email authentication is easy to get subtly wrong, and the failures are silent — your mail just starts going to spam, or someone spoofs your domain and you never find out. The existing web checkers work, but they bury the answer in jargon and rarely tell you *what to actually change*.

`mxray` does the interpretation for you:

> `p=none` isn't protection — it's **monitoring only**. Your domain is still spoofable.
> An SPF record with **11 DNS lookups** silently fails the 10-lookup limit — mail breaks for everyone.
> No DKIM on your provider's selector? Here's the **exact** record to publish.

## Features

- **One clear verdict** — can it receive mail, and how strong is its anti-spoofing posture (Strong / Partial / Weak / None).
- **Full email-DNS coverage** — MX, SPF, DKIM, DMARC, **MTA-STS**, **TLS-RPT**, **DNSSEC**.
- **Real SPF lookup counting** — follows `include:`/`redirect=` chains recursively and flags the 10-lookup limit *before* it breaks your mail.
- **Provider detection** — recognizes Google Workspace, Microsoft 365, Proton, Zoho, Amazon SES, Mailgun, SendGrid, Fastmail, iCloud, Yahoo… and tailors the fixes (and DKIM selectors probed) to it.
- **DKIM key sanity** — finds your key across 25+ common selectors and flags revoked or weak keys.
- **Copy-paste fixes** — exact records to add, with your provider's `include:` already filled in.
- **Fast** — DKIM probes and record lookups run in parallel.
- **`--json`** for monitoring/CI; exit `0` = clean, `1` = something failed.
- **Zero dependencies.** One standard-library Python file. Nothing to install.

## What it checks

| Check | Catches |
|-------|---------|
| Domain exists | NXDOMAIN, missing nameservers |
| MX | Can't receive mail; detects the provider |
| SPF | Missing, duplicate, `+all`, `?all`, deprecated `ptr`, **>10 lookups** |
| DMARC | Missing, `p=none` (not enforcing), no reporting address |
| DKIM | No key found, revoked key, weak RSA key |
| MTA-STS | Inbound-TLS policy: enforce / testing / absent |
| TLS-RPT | TLS failure reporting configured |
| DNSSEC | Zone signed & validated |

## Install

No install. Grab `mxray.py` and run it.

```bash
git clone https://github.com/utilman-exe/mxray.git
cd mxray
python3 mxray.py example.com
```

It has no dependencies, so you can also just download `mxray.py` on its own.

> **Note:** Linux and macOS ship Python 3. On Windows, install it from [python.org](https://www.python.org/downloads/) and tick *"Add Python to PATH"*.

## Usage

```bash
python3 mxray.py example.com                  # check a domain
python3 mxray.py example.com --selector k1    # probe an extra DKIM selector
python3 mxray.py example.com --json           # machine-readable output
python3 mxray.py example.com --no-color
```

You can paste a messy value — an email address or a URL — and it extracts the domain:

```bash
python3 mxray.py jane@example.com
python3 mxray.py https://example.com/contact
```

After each run it offers to copy the report to your clipboard or save it as a `.txt` in Downloads.

## Sample output

A well-configured domain:

```text
  DOMAIN
    Domain       example.com
    Provider     Google Workspace
    Nameservers  ns1.google.com, ns2.google.com
    Mail (MX)    1 aspmx.l.google.com, 5 alt1.aspmx.l.google.com
    DMARC policy reject
    DKIM         google
    MTA-STS      no
    DNSSEC       yes

  CHECKS  (8 run, 1.1s)
  ----------------------------------------------------------
  [ OK ]  Domain exists  -  2 nameserver(s)
  [ OK ]  Mail servers (MX)  -  2 host(s): aspmx.l.google.com, ...  [Google Workspace]
  [ OK ]  SPF  -  ends in -all (hard fail) — strict, recommended
  [ OK ]  DMARC  -  policy p=reject — strongest; spoofed mail is rejected
  [ OK ]  DKIM  -  google (rsa key present)
  [INFO]  MTA-STS  -  not configured (optional; enforces inbound TLS)
  [ OK ]  TLS-RPT  -  configured — you receive TLS failure reports
  [ OK ]  DNSSEC  -  signed & validated

  VERDICT
  example.com: can receive email. Anti-spoofing protection is STRONG
  (SPF ok, DMARC enforcing, DKIM present). This domain is well configured.
```

A domain that needs work — note the provider-specific fixes:

```text
  CHECKS  (8 run, 0.9s)
  ----------------------------------------------------------
  [ OK ]  Domain exists  -  1 nameserver(s)
  [ OK ]  Mail servers (MX)  -  1 host(s): ...outlook.com  [Microsoft 365]
  [FAIL]  SPF  -  no SPF record — receivers can't verify your senders
  [WARN]  DMARC  -  policy p=none — monitoring only; not blocking spoofing
  [WARN]  DKIM  -  no key on common selectors — you may use a custom one
  [INFO]  MTA-STS  -  not configured
  [INFO]  TLS-RPT  -  not configured
  [INFO]  DNSSEC  -  not signed

  VERDICT
  corp.com: can receive email. Anti-spoofing protection is NONE
  (SPF missing/broken, DMARC not enforcing, DKIM not found).

  SUGGESTED FIXES
    • Add an SPF TXT record: "v=spf1 include:spf.protection.outlook.com -all"
      (detected Microsoft 365)
    • Move DMARC from p=none to p=quarantine (then p=reject) once reports
      look clean, so spoofed mail is actually stopped.
    • Enable DKIM signing at your mail provider and publish the key
      (for Microsoft 365, enable DKIM in its admin console).
```

## How it works

`mxray` queries DNS over **HTTPS** (Google, with Cloudflare as fallback). That means it works through firewalls that block port 53, needs nothing but `urllib` from the standard library, and shows you the **authoritative** records the world sees rather than whatever your local resolver has cached. SPF chains are resolved recursively to count real DNS lookups; DKIM selectors are probed in parallel; the MTA-STS policy file is fetched over HTTPS to read its enforcement mode.

## Limitations

- DKIM selector discovery is best-effort — it probes 25+ common provider selectors, but selectors are arbitrary. If you use a custom one, pass `--selector NAME`.
- The SPF lookup count covers `include`/`redirect`/`a`/`mx`/`ptr`/`exists`; deeply nested chains are bounded to keep runtime sane.
- Blacklist (DNSBL) checks are intentionally **omitted** — services like Spamhaus refuse queries via public resolvers, so results over DoH would be unreliable.
- IPv4/again: this is a DNS-configuration auditor, not a live SMTP tester — it checks what's *published*, not a real mail handshake.

## Contributing

Issues and PRs welcome — especially additional provider fingerprints and real-world `--json` output to harden the parsers. Keep it dependency-free (standard library only).

## License

[MIT](LICENSE) — do whatever you like, just keep the copyright notice.

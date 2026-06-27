#!/usr/bin/env python3
"""
mxray - a smart email-domain doctor.

X-rays a domain's email DNS: MX (delivery), SPF, DKIM, DMARC (anti-spoofing
& deliverability), plus MTA-STS, TLS-RPT and DNSSEC. Detects the mail
provider, explains problems in plain language, and gives provider-specific
copy-paste fixes.

Queries DNS over HTTPS (Google / Cloudflare), so it works through firewalls
and shows what the world sees, not your local cache. Pure standard library,
no dependencies. Works on Linux, macOS, Windows.

Usage:
    python3 mxray.py example.com
    python3 mxray.py example.com --selector mySelector
    python3 mxray.py example.com --json
    python3 mxray.py example.com --no-color
"""

import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TYPE = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16,
        "AAAA": 28, "DNSKEY": 48}

DOH_ENDPOINTS = [
    ("https://dns.google/resolve", {}),
    ("https://cloudflare-dns.com/dns-query", {"Accept": "application/dns-json"}),
]

COMMON_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "k3",
    "mail", "dkim", "smtp", "s1", "s2", "mandrill", "dkim1", "fm1", "fm2",
    "fm3", "protonmail", "protonmail2", "protonmail3", "zoho", "zmail",
    "mxvault", "sig1", "scph0", "mte1",
]

# Mail provider fingerprints: (name, MX needles, recommended SPF include,
# likely DKIM selectors).
PROVIDERS = [
    ("Google Workspace", ["google.com", "googlemail.com"],
     "include:_spf.google.com", ["google"]),
    ("Microsoft 365", ["outlook.com", "protection.outlook.com"],
     "include:spf.protection.outlook.com", ["selector1", "selector2"]),
    ("Zoho Mail", ["zoho.com", "zoho.eu", "zohomail"],
     "include:zoho.com", ["zoho", "zmail"]),
    ("Proton Mail", ["protonmail.ch", "proton.me"],
     "include:_spf.protonmail.ch", ["protonmail", "protonmail2", "protonmail3"]),
    ("Amazon SES", ["amazonses.com"], "include:amazonses.com", []),
    ("Mailgun", ["mailgun.org", "mailgun.net"], "include:mailgun.org",
     ["mx", "smtp", "k1"]),
    ("SendGrid", ["sendgrid.net"], "include:sendgrid.net", ["s1", "s2"]),
    ("Fastmail", ["messagingengine.com", "fastmail.com"],
     "include:spf.messagingengine.com", ["fm1", "fm2", "fm3"]),
    ("iCloud / Apple", ["icloud.com", "apple.com"], "include:icloud.com", ["sig1"]),
    ("Yahoo", ["yahoodns.net"], "include:spf.mail.yahoo.com", []),
]


# --------------------------------------------------------------------------- #
# Output helpers
# --------------------------------------------------------------------------- #
class C:
    enabled = sys.stdout.isatty() and os.environ.get("TERM") != "dumb"

    @classmethod
    def disable(cls):
        cls.enabled = False

    @classmethod
    def w(cls, code, s):
        return f"\033[{code}m{s}\033[0m" if cls.enabled else s


def green(s):  return C.w("32", s)
def red(s):    return C.w("31", s)
def yellow(s): return C.w("33", s)
def cyan(s):   return C.w("36", s)
def bold(s):   return C.w("1", s)
def dim(s):    return C.w("2", s)


PASS, FAIL, WARN, INFO = "PASS", "FAIL", "WARN", "INFO"


def badge(status):
    return {PASS: green("[ OK ]"), FAIL: red("[FAIL]"),
            WARN: yellow("[WARN]"), INFO: cyan("[INFO]")}[status]


def worst_of(issues):
    statuses = [s for s, _ in issues]
    return (FAIL if FAIL in statuses else WARN if WARN in statuses
            else PASS if PASS in statuses else INFO)


# --------------------------------------------------------------------------- #
# DNS over HTTPS
# --------------------------------------------------------------------------- #
def _doh_raw(name, rtype, timeout=6):
    q = urllib.parse.urlencode({"name": name, "type": rtype})
    for base, extra in DOH_ENDPOINTS:
        try:
            req = urllib.request.Request(
                f"{base}?{q}", headers={"User-Agent": "mxray", **extra})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode())
        except Exception:
            continue
    return None


def doh_query(name, rtype, timeout=6):
    """Returns (status, [data]). status is DNS RCODE (0 OK, 3 NXDOMAIN) or
    None if every resolver was unreachable."""
    data = _doh_raw(name, rtype, timeout)
    if data is None:
        return None, []
    want = TYPE.get(rtype)
    answers = [a.get("data", "") for a in data.get("Answer", [])
               if a.get("type") == want]
    return data.get("Status", -1), answers


def doh_batch(pairs):
    """Resolve several (name, rtype) lookups in parallel. Returns a dict."""
    out = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(doh_query, n, t): (n, t) for n, t in pairs}
        for f in concurrent.futures.as_completed(futs):
            out[futs[f]] = f.result()
    return out


def clean_txt(raw):
    """DoH wraps TXT data in quotes, possibly concatenated chunks. Join it."""
    if '"' not in raw:
        return raw
    out, i, n = [], 0, len(raw)
    while i < n:
        if raw[i] == '"':
            j = i + 1
            buf = []
            while j < n and raw[j] != '"':
                if raw[j] == "\\" and j + 1 < n:
                    buf.append(raw[j + 1]); j += 2; continue
                buf.append(raw[j]); j += 1
            out.append("".join(buf)); i = j + 1
        else:
            i += 1
    return "".join(out)


# --------------------------------------------------------------------------- #
# Report container
# --------------------------------------------------------------------------- #
class Report:
    def __init__(self, domain):
        self.domain = domain
        self.info = {}
        self.checks = []
        self.diagnosis = None
        self.fixes = []

    def add(self, name, status, detail=""):
        self.checks.append((name, status, detail))


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #
def detect_provider(mx_hosts):
    for name, needles, spf_inc, sels in PROVIDERS:
        for h in mx_hosts:
            if any(nd in h for nd in needles):
                return {"name": name, "spf_include": spf_inc, "selectors": sels}
    return None


def analyse_mx(records):
    parsed = []
    for r in records:
        parts = r.split()
        if len(parts) >= 2:
            try:
                parsed.append((int(parts[0]), parts[1].rstrip(".")))
            except ValueError:
                parsed.append((9999, parts[-1].rstrip(".")))
    parsed.sort()
    return parsed


def spf_lookup_count(spf_record, _depth=0, _seen=None):
    """Count DNS-lookup-causing mechanisms, following include:/redirect=
    chains (RFC 7208 limit is 10). Bounded to avoid runaway."""
    if _seen is None:
        _seen = set()
    if _depth > 10:
        return 0
    count = 0
    for tok in spf_record.split():
        t = tok.lower().lstrip("+-~?")
        head = t.split(":", 1)[0].split("=", 1)[0]
        if head in ("a", "mx", "ptr", "exists", "include"):
            count += 1
        if head in ("include", "redirect"):
            target = tok.split(":", 1)[-1] if ":" in tok else tok.split("=", 1)[-1]
            target = target.strip().rstrip(".")
            if head == "redirect":
                count += 1
            if target and target not in _seen:
                _seen.add(target)
                _, txt = doh_query(target, "TXT")
                sub = [clean_txt(x) for x in txt
                       if clean_txt(x).lower().startswith("v=spf1")]
                if sub:
                    count += spf_lookup_count(sub[0], _depth + 1, _seen)
    return count


def analyse_spf(txt_records):
    spf = [clean_txt(t) for t in txt_records
           if clean_txt(t).lower().startswith("v=spf1")]
    issues = []
    if len(spf) == 0:
        return None, issues
    if len(spf) > 1:
        issues.append((FAIL, "multiple SPF records — invalid, must be exactly one"))
        return spf[0], issues
    rec = spf[0]
    low = rec.lower()
    if "+all" in low:
        issues.append((FAIL, "uses +all — anyone may send as you; use -all or ~all"))
    elif "-all" in low:
        issues.append((PASS, "ends in -all (hard fail) — strict, recommended"))
    elif "~all" in low:
        issues.append((PASS, "ends in ~all (soft fail) — acceptable"))
    elif "?all" in low:
        issues.append((WARN, "ends in ?all (neutral) — little protection"))
    else:
        issues.append((WARN, "no 'all' mechanism — receivers can't tell what to reject"))
    if re.search(r"(^|\s)[-+~?]?ptr(\s|:|$)", low):
        issues.append((WARN, "uses 'ptr' — deprecated and slow; remove it"))
    lookups = spf_lookup_count(rec)
    if lookups > 10:
        issues.append((FAIL, f"{lookups} DNS lookups — exceeds the SPF limit of 10; "
                             f"mail will fail SPF. Flatten or trim includes."))
    elif lookups >= 8:
        issues.append((WARN, f"{lookups}/10 DNS lookups — close to the SPF limit"))
    return rec, issues


def analyse_dmarc(txt_records):
    dmarc = [clean_txt(t) for t in txt_records
             if clean_txt(t).lower().startswith("v=dmarc1")]
    issues = []
    if not dmarc:
        return None, None, issues
    rec = dmarc[0]
    tags = {}
    for part in rec.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    policy = tags.get("p", "").lower() or None
    if policy == "reject":
        issues.append((PASS, "policy p=reject — strongest; spoofed mail is rejected"))
    elif policy == "quarantine":
        issues.append((PASS, "policy p=quarantine — spoofed mail goes to spam"))
    elif policy == "none":
        issues.append((WARN, "policy p=none — monitoring only; not blocking spoofing"))
    else:
        issues.append((WARN, "no clear policy (p=) — DMARC isn't enforcing anything"))
    if not tags.get("rua"):
        issues.append((INFO, "no rua= address — you won't receive DMARC reports"))
    return rec, policy, issues


def _dkim_probe(domain, sel):
    _, txt = doh_query(f"{sel}._domainkey.{domain}", "TXT")
    for t in txt:
        v = clean_txt(t)
        low = v.lower()
        if "v=dkim1" in low or "k=" in low or "p=" in low:
            return (sel, v)
    return None


def find_dkim(domain, selectors):
    """Probe selectors in parallel. Returns list of (selector, record)."""
    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for res in ex.map(lambda s: _dkim_probe(domain, s), selectors):
            if res:
                found.append(res)
    return found


def analyse_dkim_key(record):
    """Returns (ok, note). Detects revoked keys and weak RSA sizes."""
    low = record.lower()
    m = re.search(r"p=([a-z0-9+/=]*)", low)
    p = m.group(1) if m else ""
    if not p:
        return False, "key revoked (empty p=)"
    ktype = "ed25519" if "k=ed25519" in low else "rsa"
    if ktype == "rsa" and len(p) < 216:  # ~1024-bit SPKI ≈ 216 b64 chars
        return True, "RSA key looks shorter than 1024-bit — consider 2048-bit"
    return True, f"{ktype} key present"


def check_mta_sts(domain):
    _, txt = doh_query(f"_mta-sts.{domain}", "TXT")
    if not any("v=STSv1" in clean_txt(t) for t in txt):
        return {"record": False, "mode": None}
    mode = None
    try:
        url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
        req = urllib.request.Request(url, headers={"User-Agent": "mxray"})
        with urllib.request.urlopen(req, timeout=6) as r:
            body = r.read(4096).decode(errors="ignore")
            mm = re.search(r"mode:\s*(\w+)", body, re.I)
            mode = mm.group(1).lower() if mm else None
    except Exception:
        pass
    return {"record": True, "mode": mode}


def check_tlsrpt(txt_records):
    return any("v=TLSRPTv1" in clean_txt(t) for t in txt_records)


# --------------------------------------------------------------------------- #
# Diagnostic engine
# --------------------------------------------------------------------------- #
def diagnose(domain, extra_selectors=None):
    r = Report(domain)

    ns_raw = _doh_raw(domain, "NS")
    if ns_raw is None:
        r.add("Reach DNS", FAIL, "no DoH resolver reachable")
        r.diagnosis = ("Couldn't reach any DNS resolver — this is your own "
                       "internet connection, not the domain. Check connectivity "
                       "(try pingpoint) and re-run.")
        r.fixes = ["Confirm this machine has working internet, then retry."]
        return r
    if ns_raw.get("Status") == 3:
        r.add("Domain exists", FAIL, "NXDOMAIN — domain not registered/delegated")
        r.diagnosis = (f"The domain '{domain}' doesn't exist in DNS (NXDOMAIN). "
                       f"It's unregistered, expired, or has no nameservers.")
        r.fixes = ["Check spelling; verify the domain is registered with "
                   "nameservers set at your registrar."]
        return r

    nameservers = [a["data"].rstrip(".") for a in ns_raw.get("Answer", [])
                   if a.get("type") == TYPE["NS"]]
    dnssec = bool(ns_raw.get("AD"))
    r.info["nameservers"] = nameservers
    r.info["dnssec"] = dnssec
    r.add("Domain exists", PASS,
          f"{len(nameservers)} nameserver(s)" if nameservers else "resolves")

    # Fetch the independent records in parallel.
    b = doh_batch([(domain, "MX"), (domain, "A"), (domain, "TXT"),
                   (f"_dmarc.{domain}", "TXT"), (f"_smtp._tls.{domain}", "TXT")])
    mx = analyse_mx(b[(domain, "MX")][1])
    a_records = b[(domain, "A")][1]
    txt = b[(domain, "TXT")][1]
    dmarc_txt = b[(f"_dmarc.{domain}", "TXT")][1]
    tlsrpt_txt = b[(f"_smtp._tls.{domain}", "TXT")][1]

    r.info["mx"] = [f"{p} {h}" for p, h in mx]
    provider = detect_provider([h for _, h in mx])
    r.info["provider"] = provider["name"] if provider else None

    # MX
    if not mx:
        if a_records:
            r.add("Mail servers (MX)", WARN,
                  "no MX; mail would fall back to the A record (discouraged)")
        else:
            r.add("Mail servers (MX)", FAIL, "no MX and no A — cannot receive email")
    else:
        prov = f"  [{provider['name']}]" if provider else ""
        r.add("Mail servers (MX)", PASS,
              f"{len(mx)} host(s): {', '.join(h for _, h in mx[:3])}{prov}")

    # SPF
    spf, spf_issues = analyse_spf(txt)
    r.info["spf"] = spf
    if spf is None:
        r.add("SPF", FAIL, "no SPF record — receivers can't verify your senders")
    else:
        r.add("SPF", worst_of(spf_issues), "; ".join(t for _, t in spf_issues))

    # DMARC
    dmarc, policy, dmarc_issues = analyse_dmarc(dmarc_txt)
    r.info["dmarc_policy"] = policy
    if dmarc is None:
        r.add("DMARC", FAIL, "no DMARC record — domain is open to spoofing")
    else:
        shown = [(s, t) for s, t in dmarc_issues if s != INFO]
        r.add("DMARC", worst_of(dmarc_issues), "; ".join(t for _, t in shown))

    # DKIM (parallel probe; provider selectors first)
    selectors = list(extra_selectors or [])
    if provider:
        selectors += provider["selectors"]
    selectors += COMMON_SELECTORS
    selectors = list(dict.fromkeys(selectors))
    dkim = find_dkim(domain, selectors)
    r.info["dkim"] = [sel for sel, _ in dkim]
    dkim_ok = False
    if dkim:
        notes = []
        for sel, rec in dkim:
            ok, note = analyse_dkim_key(rec)
            dkim_ok = dkim_ok or ok
            notes.append(f"{sel} ({note})")
        st = PASS if dkim_ok else FAIL
        r.add("DKIM", st, "; ".join(notes))
    else:
        r.add("DKIM", WARN, "no key on common selectors — you may use a custom "
                            "one (re-run with --selector NAME)")

    # MTA-STS
    sts = check_mta_sts(domain)
    r.info["mta_sts"] = sts["mode"] if sts["record"] else None
    if sts["record"]:
        if sts["mode"] == "enforce":
            r.add("MTA-STS", PASS, "enforced — inbound mail requires valid TLS")
        elif sts["mode"] == "testing":
            r.add("MTA-STS", WARN, "in testing mode — not yet enforcing TLS")
        else:
            r.add("MTA-STS", WARN, f"record present but policy mode is "
                                   f"'{sts['mode'] or 'unknown'}'")
    else:
        r.add("MTA-STS", INFO, "not configured (optional; enforces inbound TLS)")

    # TLS-RPT
    if check_tlsrpt(tlsrpt_txt):
        r.add("TLS-RPT", PASS, "configured — you receive TLS failure reports")
    else:
        r.add("TLS-RPT", INFO, "not configured (optional; reports TLS problems)")

    # DNSSEC
    r.add("DNSSEC", PASS if dnssec else INFO,
          "signed & validated" if dnssec else "not signed (optional but hardens DNS)")

    _synthesise(r, mx, spf, spf_issues, dmarc, policy, dkim_ok, provider)
    return r


def _synthesise(r, mx, spf, spf_issues, dmarc, policy, dkim_ok, provider):
    can_receive = bool(mx)
    spf_ok = spf is not None and not any(s == FAIL for s, _ in spf_issues)
    dmarc_enforcing = policy in ("reject", "quarantine")
    score = sum([spf_ok, dmarc_enforcing, dkim_ok])
    protection = ["none", "weak", "partial", "strong"][score]

    recv = "can receive email" if can_receive else "CANNOT receive email (no MX)"
    r.diagnosis = (
        f"{r.domain}: {recv}. Anti-spoofing protection is {protection.upper()} "
        f"(SPF {'ok' if spf_ok else 'missing/broken'}, "
        f"DMARC {'enforcing' if dmarc_enforcing else 'not enforcing'}, "
        f"DKIM {'present' if dkim_ok else 'not found'}). ")
    if protection == "strong" and can_receive:
        r.diagnosis += "This domain is well configured for email."

    inc = provider["spf_include"] if provider else "include:_spf.YOURPROVIDER"
    fixes = []
    if not can_receive:
        fixes.append("Add MX records pointing to your mail provider so the domain "
                     "can receive email.")
    if spf is None:
        fixes.append(f'Add an SPF TXT record: "v=spf1 {inc} -all"'
                     + (f"  (detected {provider['name']})" if provider else ""))
    elif not spf_ok:
        fixes.append("Fix the SPF issues above (e.g. replace +all with -all, remove "
                     "a duplicate record, or trim includes to stay under 10 lookups).")
    if dmarc is None:
        fixes.append(f'Add DMARC at _dmarc.{r.domain}: '
                     f'"v=DMARC1; p=none; rua=mailto:you@{r.domain}" to monitor, '
                     f'then tighten to p=quarantine and p=reject.')
    elif not dmarc_enforcing:
        fixes.append("Move DMARC from p=none to p=quarantine (then p=reject) once "
                     "reports look clean, so spoofed mail is actually stopped.")
    if not dkim_ok:
        hint = (f" (for {provider['name']}, enable DKIM in its admin console)"
                if provider else "")
        fixes.append(f"Enable DKIM signing at your mail provider and publish the "
                     f"key{hint}.")
    r.fixes = fixes


# --------------------------------------------------------------------------- #
# Presentation
# --------------------------------------------------------------------------- #
def render_report(r, elapsed, color=True):
    old = C.enabled
    C.enabled = color
    try:
        L = ["", cyan("  DOMAIN")]
        rows = [("Domain", r.domain),
                ("Provider", r.info.get("provider") or dim("unknown")),
                ("Nameservers", ", ".join(r.info.get("nameservers", [])) or dim("none")),
                ("Mail (MX)", ", ".join(r.info.get("mx", [])) or dim("none")),
                ("DMARC policy", r.info.get("dmarc_policy") or dim("none")),
                ("DKIM", ", ".join(r.info.get("dkim", [])) or dim("none found")),
                ("MTA-STS", r.info.get("mta_sts") or dim("no")),
                ("DNSSEC", green("yes") if r.info.get("dnssec") else dim("no"))]
        for k, v in rows:
            L.append(f"    {k:<13}{v}")

        L += ["", bold("  CHECKS  ") + dim(f"({len(r.checks)} run, {elapsed:.1f}s)"),
              dim("  " + "-" * 58)]
        for name, status, detail in r.checks:
            line = f"  {badge(status)}  {name}"
            if detail:
                line += dim(f"  -  {detail}")
            L.append(line)

        L += ["", cyan("  VERDICT"), "  " + (r.diagnosis or "").replace("\n", "\n  ")]
        if r.fixes:
            L += ["", cyan("  SUGGESTED FIXES")]
            L += [f"    • {f}" for f in r.fixes]
        L.append("")
        return "\n".join(L)
    finally:
        C.enabled = old


# --------------------------------------------------------------------------- #
# Clipboard + file save
# --------------------------------------------------------------------------- #
def copy_to_clipboard(text):
    plat = sys.platform
    if plat == "darwin":
        cmds = [["pbcopy"]]
    elif plat.startswith("win"):
        cmds = [["clip"]]
    else:
        cmds = [["wl-copy"], ["xclip", "-selection", "clipboard"],
                ["xsel", "--clipboard", "--input"]]
    for c in cmds:
        try:
            p = subprocess.run(c, input=text, text=True, timeout=5,
                               capture_output=True)
            if p.returncode == 0:
                return True, c[0]
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            continue
    return False, None


def save_txt(text, domain):
    downloads = os.path.join(os.path.expanduser("~"), "Downloads")
    if not os.path.isdir(downloads):
        downloads = os.path.expanduser("~")
    safe = domain.replace(".", "_")
    path = os.path.join(downloads,
                        time.strftime(f"mxray_{safe}_%Y%m%d_%H%M%S.txt"))
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def handle_output(content, domain, do_copy, do_save):
    if do_copy:
        ok, tool = copy_to_clipboard(content)
        sys.stderr.write(f"✓ Copied to clipboard ({tool}).\n" if ok
                         else "✗ Clipboard copy failed "
                              "(install wl-clipboard/xclip/xsel on Linux).\n")
    if do_save:
        try:
            sys.stderr.write(f"✓ Saved: {save_txt(content, domain)}\n")
        except OSError as e:
            sys.stderr.write(f"✗ Save failed: {e}\n")


def prompt_choice():
    if not sys.stdin.isatty():
        return False, False
    sys.stderr.write("\nSave the results? "
                     "[c]lipboard, [t]xt file, [b]oth, [n]either (default n): ")
    sys.stderr.flush()
    try:
        choice = sys.stdin.readline().strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False, False
    return choice in ("c", "b"), choice in ("t", "b")


def main():
    ap = argparse.ArgumentParser(description="Smart email-domain doctor "
                                             "(MX/SPF/DKIM/DMARC/MTA-STS/DNSSEC).")
    ap.add_argument("domain", help="the domain to check, e.g. example.com")
    ap.add_argument("--selector", action="append", default=[],
                    help="extra DKIM selector to probe (repeatable)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--copy", action="store_true")
    ap.add_argument("--save", action="store_true")
    ap.add_argument("--no-prompt", action="store_true")
    args = ap.parse_args()
    if args.no_color:
        C.disable()

    domain = args.domain.strip().lower().rstrip(".")
    if "@" in domain:
        domain = domain.split("@", 1)[1]
    domain = domain.replace("https://", "").replace("http://", "").split("/")[0]

    start = time.time()
    r = diagnose(domain, extra_selectors=args.selector)
    elapsed = time.time() - start

    if args.json:
        content = json.dumps({
            "domain": r.domain,
            "info": r.info,
            "checks": [{"name": n, "status": s, "detail": d} for n, s, d in r.checks],
            "verdict": r.diagnosis,
            "fixes": r.fixes,
            "elapsed_s": round(elapsed, 2),
        }, indent=2)
        print(content)
    else:
        print(render_report(r, elapsed, color=C.enabled))
        content = render_report(r, elapsed, color=False)

    if args.copy or args.save:
        do_copy, do_save = args.copy, args.save
    elif args.no_prompt:
        do_copy, do_save = False, False
    else:
        do_copy, do_save = prompt_choice()
    handle_output(content, r.domain, do_copy, do_save)

    sys.exit(0 if not any(s == FAIL for _, s, _ in r.checks) else 1)


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except Exception:
            pass
        os._exit(0)
    except KeyboardInterrupt:
        sys.exit(130)

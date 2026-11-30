"""Sender health: what a domain's public DNS says about it, from an address alone (no message needed).

Like a domain health check: mail servers, SPF, DMARC, DKIM keys at common selectors, registration age, the Spamhaus
domain blocklist and lookalike/brand tricks. It rates the domain, not the mailbox: whether the address exists, or who
holds it, can't be known without sending mail to it, and we never do that.
"""
import asyncio
import re
from email.utils import parseaddr

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from app.analysis import live
from app.analysis.parse import ParsedEmail
from app.analysis.signals import check_domains, org_domain

# selectors the big mail platforms publish under (Google, Microsoft 365, and common defaults)
DKIM_SELECTORS = ("google", "selector1", "selector2", "default", "k1", "s1", "s2", "dkim", "mail")
# anyone can sign up here, so the domain's health says nothing about who owns a given mailbox
FREE_PROVIDERS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
    "aol.com", "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "gmx.com", "gmx.net", "mail.com",
    "zoho.com", "yandex.com", "yandex.ru", "tutanota.com", "fastmail.com",
}
SPF_ALL_RE = re.compile(r"\s([+~?-]?)all\b")
SPF_REDIRECT_RE = re.compile(r"\sredirect=([a-z0-9._-]+)")


def spf_redirect(records: list[str] | None) -> str | None:
    """The domain an SPF record hands its policy to with redirect= (only used when it has no 'all' of its own)."""
    spf = [r.lower() for r in records or [] if r.lower().startswith("v=spf1")]
    if len(spf) == 1 and not SPF_ALL_RE.search(f" {spf[0]}") and (m := SPF_REDIRECT_RE.search(f" {spf[0]}")):
        return m.group(1)
    return None


def parse_target(text: str) -> tuple[str, str] | None:
    """('address or empty', 'domain') from an address, "Name <address>" or a bare domain; None if it's neither."""
    text = text.strip()
    addr = parseaddr(text)[1] if "<" in text else text
    local, _, domain = addr.rpartition("@")
    try:
        domain = domain.strip().rstrip(".").lower().encode("idna").decode()
    except UnicodeError:
        return None
    if not live.DOMAIN_RE.match(domain) or (addr.count("@") > 1):
        return None
    return (f"{local}@{domain}" if local else ""), domain


async def txt(name: str) -> list[str] | None:
    """TXT records at a name: [] when there are none, None when DNS didn't answer."""
    try:
        answer = await dns.asyncresolver.resolve(name, "TXT", lifetime=4)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException:
        return None
    return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]


async def mx_hosts(domain: str) -> list[str] | None:
    try:
        answer = await dns.asyncresolver.resolve(domain, "MX", lifetime=4)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException:
        return None
    return [str(r.exchange).rstrip(".") for r in sorted(answer, key=lambda r: r.preference)]


def _row(id_: str, label: str, status: str, detail: str) -> dict:
    return {"id": id_, "label": label, "status": status, "detail": detail}


def mx_row(hosts: list[str] | None) -> dict:
    if hosts is None:
        return _row("mx", "Mail servers", "unavailable", "Couldn't look up the domain's mail servers.")
    if not hosts or hosts == [""]:
        detail = "The domain says it handles no email." if hosts == [""] else "The domain has no mail servers."
        return _row("mx", "Mail servers", "fail", f"{detail} Real organisations that email you can receive replies.")
    more = f" and {len(hosts) - 3} more" if len(hosts) > 3 else ""
    return _row("mx", "Mail servers", "pass", f"Receives email at {', '.join(hosts[:3])}{more}.")


def spf_row(records: list[str] | None, redirected: list[str] | None = None) -> dict:
    if records is None:
        return _row("spf", "SPF record", "unavailable", "Couldn't look up the SPF record.")
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return _row("spf", "SPF record", "fail", "No SPF record, so receivers can't tell which servers may send as this domain.")
    if len(spf) > 1:
        return _row("spf", "SPF record", "fail", f"{len(spf)} SPF records. Receivers treat that as an error, so SPF fails for every message.")
    m = SPF_ALL_RE.search(f" {spf[0].lower()}")
    qualifier = m.group(1) if m else None
    if qualifier is None and redirected:  # one level of redirect=, like gmail.com's
        target = [r.lower() for r in redirected if r.lower().startswith("v=spf1")]
        m = SPF_ALL_RE.search(f" {target[0]}") if len(target) == 1 else None
        qualifier = m.group(1) if m else None
    shown = spf[0] if len(spf[0]) <= 160 else spf[0][:157] + "..."
    if qualifier in ("", "+"):
        return _row("spf", "SPF record", "fail", f"Ends in +all, which lets any server send as this domain: {shown}")
    if qualifier in ("-", "~"):
        return _row("spf", "SPF record", "pass", f"Unlisted servers are {'rejected' if qualifier == '-' else 'marked as suspicious'}: {shown}")
    return _row("spf", "SPF record", "warn", f"Doesn't say what to do with unlisted servers (no -all or ~all): {shown}")


def dmarc_row(records: list[str] | None) -> dict:
    if records is None:
        return _row("dmarc", "DMARC policy", "unavailable", "Couldn't look up the DMARC record.")
    dmarc = [r for r in records if r.lower().replace(" ", "").startswith("v=dmarc1")]
    if not dmarc:
        return _row("dmarc", "DMARC policy", "warn", "No DMARC record, so mail that fakes this domain isn't blocked by policy.")
    m = re.search(r"\bp\s*=\s*(\w+)", dmarc[0].lower())
    policy = m.group(1) if m else "none"
    if policy in ("reject", "quarantine"):
        return _row("dmarc", "DMARC policy", "pass", f"p={policy}: mail that fails the checks is {'rejected' if policy == 'reject' else 'sent to spam'}.")
    return _row("dmarc", "DMARC policy", "warn", "p=none: the domain only monitors, so fake mail in its name still gets delivered.")


def dkim_row(found: list[str]) -> dict:
    if found:
        return _row("dkim", "DKIM keys", "pass", f"Signing key published at selector {', '.join(found)}.")
    return _row("dkim", "DKIM keys", "unavailable",
                "No key at the common selectors. That's normal for many senders; DKIM is confirmed from a real message's headers.")


def age_row(days: int | None) -> dict:
    if days is None:
        return _row("age", "Domain age", "unavailable", "The registration date couldn't be checked.")
    if days < live.NEW_DAYS:
        return _row("age", "Domain age", "fail", f"Registered {days} days ago. Phishing usually runs on brand-new domains.")
    if days < live.YOUNG_DAYS:
        return _row("age", "Domain age", "warn", f"Registered {days} days ago, less than 6 months.")
    return _row("age", "Domain age", "pass", f"Registered {days // 365} years ago." if days >= 730 else f"Registered {days} days ago.")


def blocklist_row(domain: str, status: str | None) -> dict:
    if status == "listed":
        return _row("blocklist", "Domain blocklist", "fail", f"{domain} is on the Spamhaus domain blocklist for spam, phishing or malware.")
    if status == "clean":
        return _row("blocklist", "Domain blocklist", "pass", f"{domain} is not on the Spamhaus domain blocklist.")
    return _row("blocklist", "Domain blocklist", "unavailable", "The blocklist didn't answer.")


def lookalike_row(domain: str) -> dict:
    hits = check_domains(ParsedEmail(from_addr=f"x@{domain}"))
    if not hits:
        return _row("lookalike", "Lookalike or brand trick", "pass", "Doesn't imitate a well-known brand.")
    worst = "fail" if any(s.severity == "high" for s in hits) else "warn"
    return _row("lookalike", "Lookalike or brand trick", worst, "; ".join(f"{s.title}: {', '.join(s.evidence)}" for s in hits))


def grade(rows: list[dict]) -> str:
    statuses = {r["status"] for r in rows}
    return "bad" if "fail" in statuses else "warn" if "warn" in statuses else "good"


async def check(address: str, domain: str) -> dict:
    org = org_domain(domain)
    async with httpx.AsyncClient(timeout=5, follow_redirects=True, headers={"Accept": "application/rdap+json"}) as client:
        mx, spf, dmarc, age, listed, *dkim = await asyncio.gather(
            mx_hosts(domain), txt(domain), txt(f"_dmarc.{domain}"), live.rdap_age_days(client, org),
            live.dnsbl_query(f"{org}.dbl.spamhaus.org", "dbl.spamhaus.org"),
            *(txt(f"{s}._domainkey.{domain}") for s in DKIM_SELECTORS),
        )
    target = spf_redirect(spf)
    redirected = await txt(target) if target else None
    if dmarc == [] and org != domain:  # a subdomain falls back to its organisation's policy
        dmarc = await txt(f"_dmarc.{org}")
    rows = [
        mx_row(mx), spf_row(spf, redirected), dmarc_row(dmarc),
        dkim_row([s for s, recs in zip(DKIM_SELECTORS, dkim) if recs and any("p=" in r for r in recs)]),
        age_row(age), blocklist_row(org, listed), lookalike_row(domain),
    ]
    notes = []
    if org in FREE_PROVIDERS:
        notes.append(f"{org} is a free email service. Anyone can open an address there, so a healthy domain says nothing "
                     "about who owns this mailbox. Be wary of a free address claiming to be a company or bank.")
    if address:
        notes.append("This checks the domain, not the mailbox. Whether the address exists, or who controls it, "
                     "can't be confirmed without emailing it.")
    return {"address": address, "domain": domain, "grade": grade(rows), "checks": rows, "notes": notes}

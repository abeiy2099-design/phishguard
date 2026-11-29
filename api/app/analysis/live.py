"""Network lookups about a message: domain age (RDAP), MX records and DNS blocklists for the sending IP and domains.

DEMO_MODE replaces them with values recorded in fixtures/live.json; blocklists are skipped.
"""
import asyncio
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

import dns.asyncquery
import dns.asyncresolver
import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver
import httpx

from app.analysis.parse import ParsedEmail
from app.analysis.signals import Signal, org_domain

log = logging.getLogger("phishguard.live")

RECORDED = Path(__file__).resolve().parents[2] / "fixtures" / "live.json"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
MAX_DOMAINS = 5
NEW_DAYS, YOUNG_DAYS = 30, 180


def lookup_domains(p: ParsedEmail) -> list[str]:
    candidates = [org_domain(p.from_domain)] + [org_domain(link.host) for link in p.links]
    return [d for d in dict.fromkeys(candidates) if DOMAIN_RE.match(d)][:MAX_DOMAINS]


def recorded() -> dict:
    return json.loads(RECORDED.read_text(encoding="utf-8"))


async def rdap_age_days(client: httpx.AsyncClient, domain: str) -> int | None:
    try:
        r = await client.get(f"https://rdap.org/domain/{domain}")
        if r.status_code != 200:
            return None
        for event in r.json().get("events", []):
            if event.get("eventAction") == "registration":
                registered = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                return (datetime.now(timezone.utc) - registered).days
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        log.info("rdap lookup failed for %s", domain)
    return None


async def has_mx(domain: str) -> bool | None:
    try:
        await dns.asyncresolver.resolve(domain, "MX", lifetime=3)
        return True
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False
    except dns.exception.DNSException:
        return None


# DNS blocklists, free for low-volume, non-commercial use. Spamhaus refuses queries relayed by big shared resolvers
# (including most hosting providers'), so we ask each list's own nameservers directly. Anything that still isn't a
# real answer counts as "unavailable", never as clean. A paid product needs Spamhaus DQS instead.
IP_BLOCKLISTS = ("zen.spamhaus.org", "bl.spamcop.net")
DOMAIN_BLOCKLISTS = ("dbl.spamhaus.org",)
# return codes that mean "the list didn't answer this query", not "listed"
DNSBL_ERRORS = ("127.255.255.", "127.0.1.255")

_zone_servers: dict[str, list[str]] = {}  # shortcut: cached for the process lifetime; restart if a list moves


def dnsbl_status(codes: list[str]) -> str | None:
    """Read a blocklist's A records: none means clean, 127.x means listed, error codes mean no answer."""
    if not codes:
        return "clean"
    if any(c.startswith(DNSBL_ERRORS) for c in codes):
        return None
    return "listed" if all(c.startswith("127.") for c in codes) else None


# lists that refuse shared resolvers; the others are asked through the normal resolver
DIRECT_ZONES = {"zen.spamhaus.org", "dbl.spamhaus.org"}


async def _servers(zone: str) -> list[str]:
    if zone not in _zone_servers:
        # once per process, and hosting resolvers can be slow here (seen: 3.5 s), so allow plenty of time
        ns = await dns.asyncresolver.resolve(zone, "NS", lifetime=10)
        ips: list[str] = []
        for record in list(ns)[:3]:
            ips += [a.address for a in await dns.asyncresolver.resolve(record.target, "A", lifetime=10)]
        _zone_servers[zone] = ips[:4]
    return _zone_servers[zone]


async def dnsbl_query(name: str, zone: str) -> str | None:
    """'listed', 'clean', or None when the list couldn't answer."""
    if zone not in DIRECT_ZONES:
        try:
            return dnsbl_status([r.address for r in await dns.asyncresolver.resolve(name, "A", lifetime=5)])
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return "clean"
        except dns.exception.DNSException:
            return None
    try:
        servers = await _servers(zone)
    except dns.exception.DNSException:
        return None
    query = dns.message.make_query(name, "A")
    for server in servers:
        try:
            response = await dns.asyncquery.udp(query, server, timeout=2)
        except (dns.exception.DNSException, OSError):
            continue
        if response.rcode() == dns.rcode.NXDOMAIN:
            return "clean"
        if response.rcode() == dns.rcode.NOERROR:
            return dnsbl_status([r.address for rrset in response.answer if rrset.rdtype == dns.rdatatype.A for r in rrset])
    return None


async def blocklists(ip: str, domains: list[str]) -> tuple[dict, dict]:
    reversed_ip = ".".join(reversed(ip.split("."))) if ip else ""
    ip_names = [(zone, f"{reversed_ip}.{zone}") for zone in IP_BLOCKLISTS] if ip else []
    dom_names = [(d, zone, f"{d}.{zone}") for d in domains for zone in DOMAIN_BLOCKLISTS]
    queries = [(n, zone) for zone, n in ip_names] + [(n, zone) for _, zone, n in dom_names]
    answers = await asyncio.gather(*(dnsbl_query(n, zone) for n, zone in queries))
    ip_status = {zone: a for (zone, _), a in zip(ip_names, answers)}
    dom_status: dict[str, dict] = {}
    for (d, zone, _), a in zip(dom_names, answers[len(ip_names):]):
        dom_status.setdefault(d, {})[zone] = a
    return ip_status, dom_status


async def gather_facts(p: ParsedEmail, demo_mode: bool) -> dict:
    domains = lookup_domains(p)
    sender = org_domain(p.from_domain)
    ip = p.origin_ip
    if demo_mode:
        rec = recorded()
        return {
            "source": "recorded",
            "domain_age_days": {d: rec["domain_age_days"].get(d) for d in domains},
            "sender_has_mx": rec["mx"].get(sender),
            "origin_ip": ip or None,
            # never claim a blocklist answer we didn't get
            "ip_blocklists": {zone: None for zone in IP_BLOCKLISTS} if ip else {},
            "domain_blocklists": {d: {zone: None for zone in DOMAIN_BLOCKLISTS} for d in domains},
        }
    async with httpx.AsyncClient(timeout=5, follow_redirects=True, headers={"Accept": "application/rdap+json"}) as client:
        ages = {d: await rdap_age_days(client, d) for d in domains}
    ip_status, dom_status = await blocklists(ip, domains)
    return {
        "source": "live",
        "domain_age_days": ages,
        "sender_has_mx": await has_mx(sender) if sender in domains else None,
        "origin_ip": ip or None,
        "ip_blocklists": ip_status,
        "domain_blocklists": dom_status,
    }


def facts_to_signals(facts: dict) -> list[Signal]:
    ages = facts["domain_age_days"]
    new = [f"{d} ({n} days old)" for d, n in ages.items() if n is not None and n < NEW_DAYS]
    young = [f"{d} ({n} days old)" for d, n in ages.items() if n is not None and NEW_DAYS <= n < YOUNG_DAYS]
    out = []
    if new:
        out.append(Signal("live.new_domain", "Domain registered in the last 30 days", "high", 25,
                          "Phishing sites usually run on freshly registered domains.", new))
    if young:
        out.append(Signal("live.young_domain", "Domain less than 6 months old", "low", 10,
                          "Young domains deserve a closer look.", young))
    ip_listed = [f"{facts.get('origin_ip')} on {zone}" for zone, s in facts.get("ip_blocklists", {}).items() if s == "listed"]
    if ip_listed:
        out.append(Signal("rep.ip_listed", "Sending server is on a spam blocklist", "high", 30,
                          "The server that first sent this message is listed for spam or abuse.", ip_listed))
    dom_listed = [f"{d} on {zone}" for d, zones in facts.get("domain_blocklists", {}).items() for zone, s in zones.items() if s == "listed"]
    if dom_listed:
        out.append(Signal("rep.domain_listed", "Domain is on a blocklist", "high", 35,
                          "A domain in this message is listed for spam, phishing or malware.", dom_listed))
    if facts["sender_has_mx"] is False:
        out.append(Signal("live.no_mx", "Sender domain can't receive email", "medium", 10,
                          "The sending domain has no mail servers, which is unusual for a real organisation."))
    if all(v is None for v in ages.values()) and facts["sender_has_mx"] is None:
        out.append(Signal("live.unavailable", "Domain checks unavailable", "info", 0,
                          "Registration age and mail records couldn't be checked for this message."))
    return out

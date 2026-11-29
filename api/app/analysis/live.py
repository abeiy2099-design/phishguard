"""Network lookups about the domains in a message: registration age (RDAP) and MX records.

DEMO_MODE replaces both with values recorded in fixtures/live.json.
"""
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

import dns.asyncresolver
import dns.exception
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


async def gather_facts(p: ParsedEmail, demo_mode: bool) -> dict:
    domains = lookup_domains(p)
    sender = org_domain(p.from_domain)
    if demo_mode:
        rec = recorded()
        return {
            "source": "recorded",
            "domain_age_days": {d: rec["domain_age_days"].get(d) for d in domains},
            "sender_has_mx": rec["mx"].get(sender),
        }
    async with httpx.AsyncClient(timeout=5, follow_redirects=True, headers={"Accept": "application/rdap+json"}) as client:
        ages = {d: await rdap_age_days(client, d) for d in domains}
    return {"source": "live", "domain_age_days": ages, "sender_has_mx": await has_mx(sender) if sender in domains else None}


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
    if facts["sender_has_mx"] is False:
        out.append(Signal("live.no_mx", "Sender domain can't receive email", "medium", 10,
                          "The sending domain has no mail servers, which is unusual for a real organisation."))
    if all(v is None for v in ages.values()) and facts["sender_has_mx"] is None:
        out.append(Signal("live.unavailable", "Domain checks unavailable", "info", 0,
                          "Registration age and mail records couldn't be checked for this message."))
    return out

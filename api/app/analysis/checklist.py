"""The "what we checked" table: one row per check with pass / warn / fail / unavailable / none, like a header analyzer.

It's built from the signals and lookups an analysis already has, so it never disagrees with the score.
"""
from app.analysis.parse import ParsedEmail
from app.analysis.signals import AUTH_FAIL, auth_status


def _row(id_: str, label: str, status: str, detail: str) -> dict:
    return {"id": id_, "label": label, "status": status, "detail": detail}


def _from_signals(signals: list[dict], prefixes: tuple[str, ...], ok: str) -> tuple[str, str]:
    hits = [s for s in signals if s["id"].startswith(prefixes) and s["severity"] != "info"]
    if not hits:
        return "pass", ok
    worst = "fail" if any(s["severity"] == "high" for s in hits) else "warn"
    return worst, "; ".join(s["title"] for s in hits)


def build(p: ParsedEmail, signals: list[dict], facts: dict) -> list[dict]:
    ids = {s["id"] for s in signals}
    skipped = "Not checked in demo mode." if facts.get("source") == "recorded" else None
    auth = auth_status(p)
    rows = []

    for mech, label in (("spf", "SPF"), ("dkim", "DKIM"), ("dmarc", "DMARC")):
        if mech not in auth:
            rows.append(_row(f"auth.{mech}", label, "unavailable", f"No {label} result in the headers."))
            continue
        result, source = auth[mech]
        status = "pass" if result == "pass" else "fail" if result in AUTH_FAIL[mech] else "warn"
        rows.append(_row(f"auth.{mech}", label, status, f"{label}={result} (from {source})."))
    if "auth.dkim_unaligned" in ids:
        rows.append(_row("auth.alignment", "DKIM alignment", "warn", "Signed by a different domain than the From address."))

    rows.append(_row("sender", "Sender identity", *_from_signals(signals, ("sender.",), "Display name, Reply-To and sender domain are consistent.")))
    rows.append(_row("headers", "Header anomalies", *_from_signals(signals, ("header.",), "Date, Message-ID and mail program look normal.")))
    rows.append(_row("domains", "Lookalike domains", *_from_signals(signals, ("domain.",), "No lookalike, brand-in-name or punycode domains.")))

    ip = facts.get("origin_ip")
    zones = facts.get("ip_blocklists") or {}
    if not ip:
        rows.append(_row("rep.ip", "Sending IP blocklists", "unavailable", "No public sending IP found in the Received headers."))
    else:
        listed = [z for z, s in zones.items() if s == "listed"]
        checked = [z for z, s in zones.items() if s is not None]
        status = "fail" if listed else "pass" if checked else "unavailable"
        detail = (f"{ip} is listed on {', '.join(listed)}." if listed
                  else f"{ip} is not on {', '.join(checked)}." if checked else skipped or f"Blocklists didn't answer for {ip}.")
        rows.append(_row("rep.ip", "Sending IP blocklists", status, detail))

    dom = facts.get("domain_blocklists") or {}
    answers = [s for zones in dom.values() for s in zones.values()]
    if not dom:
        rows.append(_row("rep.domain", "Domain blocklists", "none", "No domains to look up."))
    elif "rep.domain_listed" in ids:
        rows.append(_row("rep.domain", "Domain blocklists", "fail", "A domain in this message is on a blocklist."))
    elif any(a is not None for a in answers):
        rows.append(_row("rep.domain", "Domain blocklists", "pass", f"Not listed: {', '.join(dom)}."))
    else:
        rows.append(_row("rep.domain", "Domain blocklists", "unavailable", skipped or "Blocklists didn't answer."))

    ages = facts.get("domain_age_days") or {}
    if "live.new_domain" in ids:
        rows.append(_row("live.age", "Domain age", "fail", "A domain was registered in the last 30 days."))
    elif "live.young_domain" in ids:
        rows.append(_row("live.age", "Domain age", "warn", "A domain is less than 6 months old."))
    elif any(v is not None for v in ages.values()):
        rows.append(_row("live.age", "Domain age", "pass", "All domains checked are older than 6 months."))
    else:
        rows.append(_row("live.age", "Domain age", "unavailable" if ages else "none", "Registration dates couldn't be checked." if ages else "No domains to check."))

    mx = facts.get("sender_has_mx")
    rows.append(_row("live.mx", "Sender mail servers", "pass" if mx else "fail" if mx is False else "unavailable",
                     "The sender's domain receives email." if mx else "The sender's domain has no mail servers." if mx is False
                     else "Couldn't look up the sender's mail servers."))

    if not p.has_body:
        rows.append(_row("content", "Message content", "none", "Only headers were provided: links, attachments and wording weren't checked."))
    else:
        rows.append(_row("links", "Links", *_from_signals(signals, ("url.", "feed."), "No deceptive links.")) if p.links
                    else _row("links", "Links", "none", "No links."))
        rows.append(_row("attachments", "Attachments", *_from_signals(signals, ("attach.",), "No risky attachments.")) if p.attachments
                    else _row("attachments", "Attachments", "none", "No attachments."))
        rows.append(_row("language", "Wording", *_from_signals(signals, ("lang.",), "No pressure tactics, credential requests or text aimed at AI tools.")))
    return rows

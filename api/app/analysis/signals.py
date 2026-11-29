"""Rule checks. Each check is a pure function: ParsedEmail -> list[Signal]."""
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from app.analysis import data
from app.analysis.parse import Link, ParsedEmail, domain_of

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass(frozen=True)
class Signal:
    id: str
    title: str
    severity: str  # high | medium | low | info
    points: int
    detail: str
    evidence: list[str] = field(default_factory=list)


# ---------- helpers ----------

def org_domain(host: str) -> str:
    """Registrable domain, approximately (shortcut: no public suffix list; fine for scoring, not for security decisions)."""
    labels = [label for label in host.lower().strip(".").split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    if len(labels[-1]) == 2 and labels[-2] in data.MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def brand_owns(brand: str, host: str) -> bool:
    return org_domain(host) in data.BRANDS[brand]


def owned_by_any_brand(host: str) -> bool:
    return any(brand_owns(b, host) for b in data.BRANDS)


def skeleton(label: str) -> str:
    s = label.lower()
    for fake, real in data.HOMOGLYPHS.items():
        s = s.replace(fake, real)
    return s


def edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _extension(filename: str) -> str:
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else ""


DOMAIN_IN_TEXT = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?$", re.IGNORECASE)
EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


# ---------- checks ----------

AUTH_FAIL = {"dmarc": ("fail",), "spf": ("fail", "softfail"), "dkim": ("fail",)}
RECEIVED_SPF_RE = re.compile(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.IGNORECASE)


def auth_status(p: ParsedEmail) -> dict[str, tuple[str, str]]:
    """SPF, DKIM and DMARC results as {mechanism: (result, where it came from)}; missing mechanisms are left out.

    The topmost Authentication-Results wins (our own receiving server wrote it). Received-SPF and
    ARC-Authentication-Results only fill gaps, so a forged lower header can't override a real result.
    """
    out: dict[str, tuple[str, str]] = {}
    for source, header in (("Authentication-Results", p.auth_results), ("ARC-Authentication-Results", p.arc_auth_results)):
        for mech in AUTH_FAIL:
            m = re.search(rf"\b{mech}=(\w+)", header.lower())
            if m and mech not in out:
                out[mech] = (m.group(1), source)
    if "spf" not in out and (m := RECEIVED_SPF_RE.match(p.received_spf)):
        out["spf"] = (m.group(1).lower(), "Received-SPF")
    return out


def check_authentication(p: ParsedEmail) -> list[Signal]:
    status = auth_status(p)
    if not status:
        return [Signal("auth.missing", "No authentication results", "low", 5,
                       "The message carries no SPF, DKIM or DMARC results, so the sender can't be confirmed.")]
    out = []
    for mech, points, sev in (("dmarc", 25, "high"), ("spf", 15, "medium"), ("dkim", 10, "medium")):
        result, source = status.get(mech, ("", ""))
        if result in AUTH_FAIL[mech]:
            out.append(Signal(f"auth.{mech}_fail", f"{mech.upper()} {result}", sev, points,
                              f"The receiving server reported {mech.upper()}={result} for this sender.", [f"{source}: {mech}={result}"]))
    if not out and not any(result == "pass" for result, _ in status.values()):
        out.append(Signal("auth.unverified", "Nothing verifies the sender", "medium", 15,
                          "No SPF, DKIM or DMARC check passed, so anyone could have sent this in the sender's name.",
                          [f"{m}={r}" for m, (r, _) in status.items()]))
    frm = org_domain(p.from_domain)
    signed = set(p.dkim_domains) | set(re.findall(r"header\.d=([a-z0-9.-]+)", p.auth_results.lower()))
    if (status.get("dkim", ("",))[0] == "pass" and status.get("dmarc", ("",))[0] != "pass" and frm and signed
            and all(org_domain(d) != frm for d in signed)):
        out.append(Signal("auth.dkim_unaligned", "Signed by a different domain", "low", 5,
                          "The DKIM signature belongs to another domain than the From address, so it doesn't vouch for the sender.",
                          [f"From: {p.from_domain}", *(f"DKIM d={d}" for d in sorted(signed))]))
    return out


def check_headers(p: ParsedEmail) -> list[Signal]:
    out = []
    missing = [h for h, v in (("Message-ID", p.message_id), ("Date", p.date)) if not v]
    if missing:
        out.append(Signal("header.missing", "Standard headers missing", "low", 5,
                          "Real mail servers add these headers; bulk spam tools often leave them out.", missing))
    try:
        sent = parsedate_to_datetime(p.date) if p.date else None
    except (TypeError, ValueError):
        sent = None
    if sent and sent.tzinfo and sent - datetime.now(timezone.utc) > timedelta(days=1):
        out.append(Signal("header.future_date", "Dated in the future", "medium", 10,
                          "The Date header is more than a day ahead, a sign of a forged or badly made message.", [p.date]))
    if p.x_mailer and data.BULK_MAILERS.search(p.x_mailer):
        out.append(Signal("header.bulk_mailer", "Sent with a bulk-mailing script", "medium", 15,
                          "The message was sent with a mass-mailing or scripting tool that phishing kits commonly use.",
                          [p.x_mailer[:120]]))
    mid = domain_of(p.message_id.strip("<>"))
    frm = org_domain(p.from_domain)
    if mid and frm and org_domain(mid) not in {frm, org_domain(p.return_path_domain)} and org_domain(mid) not in data.MAIL_PLATFORMS:
        out.append(Signal("header.message_id_domain", "Message-ID from another domain", "low", 5,
                          "The Message-ID was created by a server that isn't the sender's. Mail services do this, so it counts little on its own.",
                          [f"From: {p.from_domain}", f"Message-ID: {p.message_id[:120]}"]))
    if not p.has_body:
        out.append(Signal("header.headers_only", "Only headers were provided", "info", 0,
                          "There was no body, links or attachments to check. Paste the full message for a complete analysis."))
    return out


def check_sender(p: ParsedEmail) -> list[Signal]:
    out = []
    frm = org_domain(p.from_domain)
    if p.reply_to_domain and frm and org_domain(p.reply_to_domain) != frm:
        out.append(Signal("sender.reply_to_mismatch", "Replies go to a different domain", "medium", 15,
                          "Reply-To points somewhere other than the From domain, so answers would go to someone else.",
                          [f"From: {p.from_addr}", f"Reply-To: {p.reply_to}"]))
    if p.return_path_domain and frm and org_domain(p.return_path_domain) != frm:
        out.append(Signal("sender.return_path_mismatch", "Envelope sender differs", "low", 5,
                          "Return-Path uses another domain. Mailing services do this legitimately, but so do spoofers.",
                          [f"Return-Path: {p.return_path}"]))
    m = EMAIL_IN_TEXT.search(p.from_name)
    if m and org_domain(m.group(1)) != frm:
        out.append(Signal("sender.display_name_email", "Display name shows a different address", "high", 30,
                          "The sender's name contains an email address that doesn't match the real sending address.",
                          [f'"{p.from_name}" <{p.from_addr}>']))
    name = re.sub(r"[^a-z]", "", p.from_name.lower())
    for brand in data.BRANDS:
        if brand in name and not brand_owns(brand, p.from_domain):
            out.append(Signal("sender.brand_impersonation", f"Claims to be {brand.title()}", "medium", 20,
                              f"The sender's name mentions {brand.title()}, but the message wasn't sent from a {brand.title()} domain.",
                              [f'"{p.from_name}" <{p.from_addr}>']))
            break
    return out


def _hosts(p: ParsedEmail) -> list[str]:
    hosts = [p.from_domain, p.reply_to_domain] + [link.host for link in p.links]
    return list(dict.fromkeys(h for h in hosts if h))


def check_domains(p: ParsedEmail) -> list[Signal]:
    puny, lookalike, brand_in_name = [], [], []
    for host in _hosts(p):
        if any(label.startswith("xn--") for label in host.split(".")):
            try:
                shown = host.encode().decode("idna")
            except UnicodeError:
                shown = host
            puny.append(f"{host} ({shown})")
        if owned_by_any_brand(host):
            continue
        label = org_domain(host).split(".")[0]
        tokens = re.split(r"[-_]", label)
        skel_tokens = re.split(r"[-_]", skeleton(label))
        for brand in data.BRANDS:
            if brand in tokens or label == brand:
                brand_in_name.append(f"{host} (uses '{brand}')")
                break
            if brand in skel_tokens or (brand in data.TYPO_BRANDS and any(edit_distance(t, brand) == 1 for t in tokens)):
                lookalike.append(f"{host} (looks like {brand})")
                break
    out = []
    if lookalike:
        out.append(Signal("domain.lookalike", "Lookalike domain", "high", 35,
                          "A domain imitates a well-known brand using swapped characters or a typo.", lookalike))
    if brand_in_name:
        out.append(Signal("domain.brand_in_domain", "Brand name in an unrelated domain", "medium", 20,
                          "A domain uses a brand's name but isn't owned by that brand.", brand_in_name))
    if puny:
        out.append(Signal("domain.punycode", "Internationalized (punycode) domain", "medium", 15,
                          "Punycode domains can show characters that look identical to Latin letters.", puny))
    return out


def _text_host(link: Link) -> str:
    m = DOMAIN_IN_TEXT.match(link.text.strip())
    return m.group(1).lower() if m else ""


def check_urls(p: ParsedEmail) -> list[Signal]:
    mismatch, ip_hosts, shorteners, risky, userinfo = [], [], [], [], []
    for link in p.links:
        host = link.host
        if not host:
            continue
        shown = _text_host(link)
        if shown and org_domain(shown) != org_domain(host):
            mismatch.append(f'"{link.text}" -> {host}')
        if re.fullmatch(r"[\d.]+", host) or ":" in host:
            ip_hosts.append(link.href)
        if host in data.URL_SHORTENERS:
            shorteners.append(link.href)
        if host.rsplit(".", 1)[-1] in data.RISKY_TLDS:
            risky.append(host)
        if "@" in link.netloc:
            userinfo.append(link.href)

    def uniq(items: list[str]) -> list[str]:
        return list(dict.fromkeys(items))[:10]

    out = []
    if mismatch:
        out.append(Signal("url.text_mismatch", "Link text hides the real destination", "high", 30,
                          "A link shows one address but actually goes to a different domain.", uniq(mismatch)))
    if ip_hosts:
        out.append(Signal("url.ip_host", "Link to a bare IP address", "high", 25,
                          "Legitimate companies rarely link to raw IP addresses.", uniq(ip_hosts)))
    if userinfo:
        out.append(Signal("url.userinfo", "Link with a misleading '@'", "medium", 20,
                          "Everything before '@' in a link is ignored by the browser and can be used to fake the destination.", uniq(userinfo)))
    if shorteners:
        out.append(Signal("url.shortener", "Shortened link", "low", 10,
                          "Short links hide where they lead.", uniq(shorteners)))
    if risky:
        out.append(Signal("url.risky_tld", "Link to a high-abuse domain ending", "low", 10,
                          "These domain endings are cheap and often used for throwaway phishing sites.", uniq(risky)))
    return out


def check_language(p: ParsedEmail) -> list[Signal]:
    text = p.all_text.lower()
    urgency = [ph for ph in data.URGENCY_PHRASES if ph in text]
    creds = [ph for ph in data.CREDENTIAL_PHRASES if ph in text]
    out = []
    if len(urgency) >= 2:
        out.append(Signal("lang.urgency", "Pressure to act fast", "medium", 10,
                          "The message pushes for quick action, a common way to stop people from checking.", urgency[:8]))
    if creds and p.links:
        out.append(Signal("lang.credentials", "Asks for sign-in or payment details", "medium", 15,
                          "The message talks about passwords, accounts or payment and includes links.", creds[:8]))
    return out


def check_ai_instructions(p: ParsedEmail) -> list[Signal]:
    hits = [m.group(0) for pat in data.AI_INSTRUCTION_PATTERNS for m in [re.search(pat, p.all_text, re.IGNORECASE)] if m]
    if not hits:
        return []
    return [Signal("lang.ai_instructions", "Hidden instructions aimed at AI tools", "high", 30,
                   "The message contains text written to steer an AI filter or assistant, which legitimate senders don't do.",
                   hits[:8])]


def check_attachments(p: ParsedEmail) -> list[Signal]:
    exe, macro, double, archive, html = [], [], [], [], []
    for a in p.attachments:
        name = a.filename.lower()
        ext = _extension(name)
        parts = name.split(".")
        if len(parts) >= 3 and parts[-2] in data.DOCUMENT_EXTS and ext in data.EXECUTABLE_EXTS | data.HTML_EXTS | data.ARCHIVE_EXTS:
            double.append(a.filename)
        elif ext in data.EXECUTABLE_EXTS:
            exe.append(a.filename)
        if ext in data.MACRO_EXTS:
            macro.append(a.filename)
        if ext in data.ARCHIVE_EXTS:
            archive.append(a.filename)
        if ext in data.HTML_EXTS:
            html.append(a.filename)
    out = []
    if double:
        out.append(Signal("attach.double_ext", "Attachment with a disguised file type", "high", 40,
                          "The file name pretends to be a document but ends in a different type.", double))
    if exe:
        out.append(Signal("attach.executable", "Executable attachment", "high", 40,
                          "Programs and scripts sent by email are a classic way to install malware.", exe))
    if macro:
        out.append(Signal("attach.macro", "Office file with macros", "high", 35,
                          "Macro-enabled documents can run code when opened.", macro))
    if html:
        out.append(Signal("attach.html", "HTML attachment", "medium", 25,
                          "HTML files open in the browser and are used for fake sign-in pages.", html))
    if archive:
        out.append(Signal("attach.archive", "Compressed attachment", "low", 10,
                          "Archives can hide files from mail scanners.", archive))
    return out


STATIC_CHECKS = (
    check_authentication, check_headers, check_sender, check_domains, check_urls, check_language, check_ai_instructions, check_attachments,
)


def static_signals(p: ParsedEmail) -> list[Signal]:
    return [s for check in STATIC_CHECKS for s in check(p)]

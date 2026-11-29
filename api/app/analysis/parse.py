"""Turn raw RFC 5322 bytes into plain data. Nothing is rendered, fetched or executed."""
import email
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

MAX_PARTS = 200
MAX_LINKS = 500
MAX_BODY_CHARS = 200_000
MAX_RECEIVED = 30

URL_RE = re.compile(r"""\bhttps?://[^\s<>"'()\[\]{}]+""", re.IGNORECASE)
# IPv4 in a Received "from" clause, e.g. "from mail.example (mail.example [203.0.113.7])"
RECEIVED_IP_RE = re.compile(r"[\[(](\d{1,3}(?:\.\d{1,3}){3})[\])]")
DKIM_D_RE = re.compile(r"(?:^|;)\s*d=([a-z0-9.-]+)", re.IGNORECASE)


@dataclass
class Link:
    href: str
    text: str = ""

    @property
    def host(self) -> str:
        try:
            return (urlsplit(self.href).hostname or "").rstrip(".")
        except ValueError:
            return ""

    @property
    def netloc(self) -> str:
        try:
            return urlsplit(self.href).netloc
        except ValueError:
            return ""


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class ParsedEmail:
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: list[str] = field(default_factory=list)
    date: str = ""
    message_id: str = ""
    auth_results: str = ""  # topmost header only: the one our own receiving server added
    received_spf: str = ""  # topmost Received-SPF, used when Authentication-Results lacks an SPF result
    arc_auth_results: str = ""  # topmost ARC-Authentication-Results, same fallback role
    dkim_domains: list[str] = field(default_factory=list)  # d= of each DKIM-Signature
    x_mailer: str = ""
    received: list[str] = field(default_factory=list)
    text: str = ""
    html_text: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_addr)

    @property
    def reply_to_domain(self) -> str:
        return domain_of(self.reply_to)

    @property
    def return_path_domain(self) -> str:
        return domain_of(self.return_path)

    @property
    def has_body(self) -> bool:
        return bool(self.text.strip() or self.html_text.strip() or self.attachments)

    @property
    def origin_ip(self) -> str:
        """Earliest public IPv4 in the Received chain: the server that first handed the message to the internet.

        shortcut: IPv4 only, and trusts the chain as written (lower hops can be forged); fine for blocklist lookups.
        """
        for hop in reversed(self.received):
            for m in RECEIVED_IP_RE.finditer(hop.split(" by ")[0]):
                try:
                    if ipaddress.IPv4Address(m.group(1)).is_global:
                        return m.group(1)
                except ValueError:
                    continue
        return ""

    @property
    def all_text(self) -> str:
        return f"{self.subject}\n{self.text}\n{self.html_text}"


def domain_of(addr: str) -> str:
    return addr.rpartition("@")[2].strip().strip(">").rstrip(".").lower() if "@" in addr else ""


class _HtmlText(HTMLParser):
    """Collects visible text and <a href> pairs; script/style contents are dropped."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.chunks: list[str] = []
        self._href: str | None = None
        self._anchor: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._anchor = []

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            if self._href.lower().startswith(("http://", "https://")):
                self.links.append(Link(self._href.strip(), " ".join("".join(self._anchor).split())))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.chunks.append(data)
        if self._href is not None:
            self._anchor.append(data)


def _header(msg: EmailMessage, name: str) -> str:
    try:
        value = msg.get(name)
        return " ".join(str(value).split()) if value is not None else ""
    except Exception:  # malformed headers must never stop an analysis
        return ""


def _all_headers(msg: EmailMessage, name: str) -> list[str]:
    try:
        return [" ".join(str(v).split()) for v in (msg.get_all(name) or [])]
    except Exception:
        return []


def _decode(part: EmailMessage) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
    except Exception:
        pass
    payload = part.get_payload(decode=True) or b""
    return payload.decode(part.get_content_charset() or "utf-8", errors="replace") if isinstance(payload, bytes) else ""


def parse_message(raw: bytes) -> ParsedEmail:
    msg = email.message_from_bytes(raw, policy=policy.default)
    from_name, from_addr = parseaddr(_header(msg, "From"))
    out = ParsedEmail(
        subject=_header(msg, "Subject"),
        from_name=from_name,
        from_addr=from_addr.lower(),
        reply_to=parseaddr(_header(msg, "Reply-To"))[1].lower(),
        return_path=parseaddr(_header(msg, "Return-Path"))[1].lower(),
        to=[a.lower() for _, a in getaddresses(_all_headers(msg, "To")) if a][:50],
        date=_header(msg, "Date"),
        message_id=_header(msg, "Message-ID"),
        auth_results=(_all_headers(msg, "Authentication-Results") or [""])[0],
        received_spf=(_all_headers(msg, "Received-SPF") or [""])[0],
        arc_auth_results=(_all_headers(msg, "ARC-Authentication-Results") or [""])[0],
        dkim_domains=[m.group(1).lower().rstrip(".") for h in _all_headers(msg, "DKIM-Signature")[:10] if (m := DKIM_D_RE.search(h))],
        x_mailer=_header(msg, "X-Mailer") or _header(msg, "User-Agent"),
        received=_all_headers(msg, "Received")[:MAX_RECEIVED],
    )

    texts: list[str] = []
    htmls: list[str] = []
    for i, part in enumerate(msg.walk()):
        if i >= MAX_PARTS:
            break
        if part.is_multipart():
            continue
        filename = part.get_filename()
        ctype = part.get_content_type()
        if filename or part.is_attachment():
            payload = part.get_payload(decode=True) or b""
            out.attachments.append(
                Attachment(filename or "(unnamed)", ctype, len(payload), hashlib.sha256(payload).hexdigest())
            )
        elif ctype == "text/plain":
            texts.append(_decode(part))
        elif ctype == "text/html":
            htmls.append(_decode(part))

    out.text = "\n".join(texts)[:MAX_BODY_CHARS]
    html = _HtmlText()
    try:
        html.feed("\n".join(htmls)[:MAX_BODY_CHARS])
        html.close()
    except Exception:
        pass
    out.html_text = " ".join(" ".join(html.chunks).split())[:MAX_BODY_CHARS]

    seen: set[tuple[str, str]] = set()
    plain_links = [Link(m.group(0).rstrip(".,;:!?")) for m in URL_RE.finditer(out.text)]
    for link in html.links + plain_links:
        key = (link.href, link.text)
        if key not in seen and len(out.links) < MAX_LINKS:
            seen.add(key)
            out.links.append(link)
    return out


def looks_like_email(parsed: ParsedEmail) -> bool:
    return bool(parsed.from_addr or parsed.subject or parsed.message_id)

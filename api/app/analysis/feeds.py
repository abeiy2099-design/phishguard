"""Optional reputation feeds. Off unless configured; DEMO_MODE uses recorded results."""
import logging
from typing import Protocol

import httpx

from app.analysis import live
from app.analysis.parse import ParsedEmail
from app.analysis.signals import Signal
from app.config import Settings

log = logging.getLogger("phishguard.feeds")
MAX_HOSTS = 10


class Feed(Protocol):
    name: str

    async def listed_hosts(self, hosts: list[str]) -> list[str]: ...


class URLhaus:
    """abuse.ch URLhaus host lookup. Needs a free Auth-Key from https://auth.abuse.ch/."""

    name = "URLhaus"
    endpoint = "https://urlhaus-api.abuse.ch/v1/host/"

    def __init__(self, auth_key: str, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._key = auth_key
        self._transport = transport

    async def listed_hosts(self, hosts: list[str]) -> list[str]:
        listed = []
        async with httpx.AsyncClient(timeout=5, transport=self._transport, headers={"Auth-Key": self._key}) as client:
            for host in hosts:
                r = await client.post(self.endpoint, data={"host": host})
                body = r.json() if r.status_code == 200 else {}
                if body.get("query_status") == "ok" and int(body.get("url_count") or 0) > 0:
                    listed.append(host)
        return listed


class RecordedFeed:
    name = "recorded feed"

    async def listed_hosts(self, hosts: list[str]) -> list[str]:
        known = set(live.recorded().get("listed_hosts", []))
        return [h for h in hosts if h in known]


def configured_feeds(settings: Settings) -> list[Feed]:
    if settings.demo_mode:
        return [RecordedFeed()]
    return [URLhaus(settings.urlhaus_auth_key)] if settings.urlhaus_auth_key else []


async def feed_signals(p: ParsedEmail, feeds: list[Feed]) -> list[Signal]:
    hosts = list(dict.fromkeys(link.host for link in p.links if link.host))[:MAX_HOSTS]
    evidence = []
    for feed in feeds:
        try:
            evidence += [f"{h} ({feed.name})" for h in await feed.listed_hosts(hosts)]
        except (httpx.HTTPError, ValueError) as exc:
            log.warning("feed %s failed: %s", feed.name, exc)
    if not evidence:
        return []
    return [Signal("feed.listed", "Link host is on a threat list", "high", 50,
                   "A reputation feed lists a linked host as hosting malware or phishing.", evidence)]

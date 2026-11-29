"""Parse -> checks -> score. Returns a JSON-ready dict stored on the analysis row."""
from dataclasses import asdict

from app.analysis import feeds as feeds_mod
from app.analysis import live
from app.analysis.parse import parse_message
from app.analysis.signals import SEVERITY_ORDER, Signal, static_signals
from app.config import Settings

HIGH_RISK, MEDIUM_RISK = 60, 30


def score(signals: list[Signal]) -> tuple[int, str]:
    total = min(100, sum(s.points for s in signals))
    return total, "high" if total >= HIGH_RISK else "medium" if total >= MEDIUM_RISK else "low"


async def analyze(raw: bytes, settings: Settings, feeds: list[feeds_mod.Feed] | None = None) -> dict:
    p = parse_message(raw)
    facts = await live.gather_facts(p, settings.demo_mode)
    signals = static_signals(p) + live.facts_to_signals(facts)
    signals += await feeds_mod.feed_signals(p, feeds if feeds is not None else feeds_mod.configured_feeds(settings))
    signals.sort(key=lambda s: (SEVERITY_ORDER[s.severity], -s.points))
    total, level = score(signals)
    return {
        "score": total,
        "level": level,
        "signals": [asdict(s) for s in signals],
        "summary": {
            "subject": p.subject,
            "from_name": p.from_name,
            "from_addr": p.from_addr,
            "reply_to": p.reply_to,
            "return_path": p.return_path,
            "to": p.to,
            "date": p.date,
            "message_id": p.message_id,
            "auth_results": p.auth_results,
        },
        "received": p.received,
        "links": [{"href": link.href, "text": link.text, "host": link.host} for link in p.links[:100]],
        "attachments": [asdict(a) for a in p.attachments],
        "live": facts,
    }

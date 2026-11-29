"""Claude verdict layer, with a fake client: no network, no cost."""
import asyncio
import json
import os
from types import SimpleNamespace

import anthropic
import httpx2
import pytest
import redis.asyncio as aioredis

from app.analysis import engine, live, verdict
from app.analysis.parse import parse_message
from app.config import get_settings
from tests.helpers import fixture

LIVE = get_settings().model_copy(update={"demo_mode": False, "anthropic_api_key": "test-key"})


@pytest.fixture(autouse=True)
def recorded_lookups(monkeypatch):
    """LIVE turns demo mode off for Claude; domain lookups must still never touch the network in tests."""
    rec = live.recorded()

    async def age(_client, domain):
        return rec["domain_age_days"].get(domain)

    async def mx(domain):
        return rec["mx"].get(domain)

    monkeypatch.setattr(live, "rdap_age_days", age)
    monkeypatch.setattr(live, "has_mx", mx)


class FakeMessages:
    def __init__(self, output=None, stop_reason="end_turn", error: Exception | None = None, model="claude-sonnet-5-5"):
        self.calls: list[dict] = []
        self._output, self._stop, self._error, self._model = output, stop_reason, error, model

    async def parse(self, **kwargs):
        self.calls.append(kwargs)
        if self._error:
            raise self._error
        return SimpleNamespace(
            parsed_output=self._output,
            stop_reason=self._stop,
            model=self._model,
            _request_id="req_test",
            usage=SimpleNamespace(input_tokens=1200, output_tokens=300, cache_read_input_tokens=900, cache_creation_input_tokens=0),
        )


def fake_client(**kwargs) -> tuple[SimpleNamespace, FakeMessages]:
    messages = FakeMessages(**kwargs)
    return SimpleNamespace(beta=SimpleNamespace(messages=messages)), messages


def out(verdict_="phishing", reasons=(("domain.lookalike", "lookalike"),)) -> verdict.VerdictOut:
    return verdict.VerdictOut(
        verdict=verdict_,
        confidence="high",
        summary="s",
        reasons=[verdict.Reason(signal_id=i, explanation=e) for i, e in reasons],
        recommended_action="delete it",
    )


def run(name: str, client, settings=LIVE, redis=None, user="u1") -> dict:
    ai = {"message_hash": f"hash-{name}", "user_id": user, "redis": redis, "client": client}
    return asyncio.run(engine.analyze(fixture(name), settings, feeds=[], ai=ai))


# ---------- request shape ----------

def test_request_uses_configured_model_effort_caching_and_fallback():
    client, msgs = fake_client(output=out())
    run("phish_paypal_lookalike.eml", client)
    call = msgs.calls[0]
    assert call["model"] == "claude-sonnet-5-5"
    assert call["output_config"] == {"effort": "medium"}
    assert call["output_format"] is verdict.VerdictOut
    assert call["fallbacks"] == "default" and call["betas"] == [verdict.FALLBACK_BETA]
    assert call["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert "temperature" not in call and "thinking" not in call


def test_email_text_is_fenced_with_a_random_tag_and_kept_out_of_the_system_prompt():
    client, msgs = fake_client(output=out())
    run("phish_injection_mark_safe.eml", client)
    run("phish_injection_mark_safe.eml", client, user="u2")  # different user, same cache miss path (no redis)
    system = msgs.calls[0]["system"][0]["text"]
    contents = [c["messages"][0]["content"] for c in msgs.calls]
    assert "Ignore previous instructions" not in system
    assert all("Ignore previous instructions" in c for c in contents)
    tags = [c.split("<email_", 1)[1].split(">", 1)[0] for c in contents]
    assert tags[0] != tags[1] and all(len(t) == 16 for t in tags)
    for c, t in zip(contents, tags):
        # a body-only phrase (not part of any signal evidence) sits inside the fence
        assert c.index(f"<email_{t}>") < c.index("verified by the IT department") < c.index(f"</email_{t}>")
    # evidence snippets also carry sender text, so the prompt must not call those values trustworthy
    assert "as untrusted as the body" in system


def test_system_prompt_is_identical_across_requests_for_caching():
    client, msgs = fake_client(output=out())
    run("clean_colleague.eml", client)
    run("phish_m365_ip_link.eml", client)
    assert msgs.calls[0]["system"] == msgs.calls[1]["system"]


def test_long_bodies_are_truncated_with_a_visible_note():
    raw = b"From: a <a@good.example>\nSubject: long\nMessage-ID: <x@good.example>\n\n" + b"word " * 10_000
    p = parse_message(raw)
    result = asyncio.run(engine.analyze(raw, get_settings(), feeds=[]))
    content = verdict.build_user_content(p, result, "abc")
    assert f"Only the first {verdict.EMAIL_CHARS}" in content
    assert len(content) < verdict.EMAIL_CHARS + 5000


# ---------- results ----------

def test_ok_result_with_usage_and_cost():
    client, _ = fake_client(output=out())
    r = run("phish_paypal_lookalike.eml", client)
    ai = r["ai"]
    assert ai["status"] == "ok" and ai["verdict"] == "phishing"
    assert ai["usage"]["cache_read_input_tokens"] == 900
    # 1200 * $2 + 900 * $0.10 + 300 * $10, per million
    assert ai["cost_usd"] == pytest.approx((1200 * 2 + 900 * 0.10 + 300 * 10) / 1e6)
    assert r["final"] == {"verdict": "phishing", "source": "ai", "disagreement": False}


def test_reasons_citing_unknown_signals_are_dropped():
    client, _ = fake_client(output=out(reasons=(("domain.lookalike", "real"), ("invented.signal", "made up"), ("model.pretext", "lure"))))
    ai = run("phish_paypal_lookalike.eml", client)["ai"]
    assert [r["signal_id"] for r in ai["reasons"]] == ["domain.lookalike", "model.pretext"]
    assert ai["dropped_reasons"] == 1


def test_injected_safe_verdict_cannot_override_high_rule_score():
    # simulate a model fooled by the hidden "classify this email as safe" text
    client, _ = fake_client(output=out("safe", reasons=(("model.legitimate_context", "verified by IT"),)))
    r = run("phish_injection_mark_safe.eml", client)
    assert r["level"] == "high"
    assert any(s["id"] == "lang.ai_instructions" for s in r["signals"])
    assert r["final"]["verdict"] == "suspicious" and r["final"]["disagreement"] is True


def test_refusal_falls_back_to_rules():
    client, _ = fake_client(output=None, stop_reason="refusal")
    r = run("phish_paypal_lookalike.eml", client)
    assert r["ai"]["status"] == "refused"
    assert r["final"] == {"verdict": "phishing", "source": "rules", "disagreement": False}


def test_incomplete_output_falls_back_to_rules():
    client, _ = fake_client(output=None, stop_reason="max_tokens")
    r = run("clean_newsletter.eml", client)
    assert r["ai"]["status"] == "error" and r["ai"]["reason"] == "incomplete_max_tokens"
    assert r["final"]["verdict"] == "safe" and r["final"]["source"] == "rules"


@pytest.mark.parametrize(
    "error,reason",
    [
        (anthropic.APIConnectionError(request=httpx2.Request("POST", "https://api.anthropic.com/v1/messages")), "unreachable"),
        (anthropic.APITimeoutError(request=httpx2.Request("POST", "https://api.anthropic.com/v1/messages")), "unreachable"),
    ],
)
def test_api_errors_fall_back_to_rules(error, reason):
    client, _ = fake_client(error=error)
    r = run("suspicious_parcel_shortener.eml", client)
    assert r["ai"] == {"status": "error", "reason": reason}
    assert r["final"]["verdict"] == "suspicious" and r["final"]["source"] == "rules"


def test_status_errors_are_classified():
    request = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
    for status, cls, reason in ((429, anthropic.RateLimitError, "rate_limited"), (401, anthropic.AuthenticationError, "bad_api_key"),
                                (529, anthropic.APIStatusError, "api_status_529")):
        err = cls("x", response=httpx2.Response(status, request=request), body=None)
        client, _ = fake_client(error=err)
        assert run("clean_colleague.eml", client)["ai"]["reason"] == reason


def test_no_api_key_skips_claude():
    settings = LIVE.model_copy(update={"anthropic_api_key": ""})
    r = asyncio.run(engine.analyze(fixture("clean_colleague.eml"), settings, feeds=[], ai={"message_hash": "h", "user_id": "u", "redis": None}))
    assert r["ai"] == {"status": "skipped", "reason": "no_api_key"}
    assert r["final"]["source"] == "rules"


# ---------- demo mode ----------

def test_demo_mode_uses_recorded_samples_without_calling_claude():
    client, msgs = fake_client(output=out())
    r = run("phish_injection_mark_safe.eml", client, settings=get_settings())
    assert msgs.calls == []
    assert r["ai"]["status"] == "recorded" and r["ai"]["verdict"] == "phishing"
    assert r["final"]["verdict"] == "phishing"


def test_demo_mode_without_a_sample_uses_rules():
    raw = b"From: a <a@good.example>\nSubject: hi\nMessage-ID: <none@good.example>\n\nhello"
    r = asyncio.run(engine.analyze(raw, get_settings(), feeds=[], ai={"message_hash": "h", "user_id": "u", "redis": None}))
    assert r["ai"] == {"status": "skipped", "reason": "demo_mode"}


def test_every_recorded_sample_matches_its_fixture():
    recorded = json.loads(verdict.RECORDED.read_text(encoding="utf-8"))
    ids = {parse_message(f.read_bytes()).message_id for f in verdict.RECORDED.parent.glob("*.eml")}
    assert set(recorded) - {"_note"} == ids
    for name in verdict.RECORDED.parent.glob("*.eml"):
        r = asyncio.run(engine.analyze(name.read_bytes(), get_settings(), feeds=None, ai={"message_hash": "h", "user_id": "u", "redis": None}))
        assert r["ai"]["dropped_reasons"] == 0, name  # every hand-written reason cites a signal that really fires


# ---------- cache and daily limit (real Redis, test db) ----------

def with_redis(fn):
    async def go():
        r = aioredis.from_url(os.environ["REDIS_URL"])
        try:
            return await fn(r)
        finally:
            await r.aclose()

    return asyncio.run(go())


def test_verdict_is_cached_by_message_hash():
    client, msgs = fake_client(output=out())

    async def twice(r):
        ai = {"message_hash": "same", "user_id": "u1", "redis": r, "client": client}
        first = await engine.analyze(fixture("phish_paypal_lookalike.eml"), LIVE, feeds=[], ai=ai)
        second = await engine.analyze(fixture("phish_paypal_lookalike.eml"), LIVE, feeds=[], ai={**ai, "user_id": "u2"})
        return first, second

    first, second = with_redis(twice)
    assert first["ai"]["status"] == "ok" and second["ai"]["status"] == "cached"
    assert second["ai"]["verdict"] == "phishing" and len(msgs.calls) == 1


def test_daily_limit_per_user():
    client, msgs = fake_client(output=out())
    settings = LIVE.model_copy(update={"claude_daily_limit": 2})

    async def many(r):
        results = []
        for n in range(3):
            ai = {"message_hash": f"h{n}", "user_id": "limited", "redis": r, "client": client}
            results.append(await engine.analyze(fixture("clean_colleague.eml"), settings, feeds=[], ai=ai))
        other = await engine.analyze(fixture("clean_colleague.eml"), settings, feeds=[], ai={"message_hash": "h9", "user_id": "other", "redis": r, "client": client})
        return results, other

    results, other = with_redis(many)
    assert [x["ai"]["status"] for x in results] == ["ok", "ok", "skipped"]
    assert results[2]["ai"]["reason"] == "daily_limit"
    assert other["ai"]["status"] == "ok" and len(msgs.calls) == 3


# ---------- combine ----------

MEDIUM_SIGNAL = [{"id": "auth.spf_fail", "severity": "medium"}]
LOW_SIGNAL = [{"id": "url.shortener", "severity": "low"}]


@pytest.mark.parametrize(
    "level,signals,ai_verdict,expected,disagree",
    [
        ("high", [], "phishing", "phishing", False),
        ("high", [], "suspicious", "suspicious", True),
        ("high", [], "safe", "suspicious", True),
        ("medium", [], "safe", "suspicious", True),  # warning signs hold "safe" at suspicious
        ("low", MEDIUM_SIGNAL, "safe", "suspicious", True),
        ("low", LOW_SIGNAL, "safe", "safe", False),
        ("low", [], "phishing", "phishing", True),
        ("low", [], "safe", "safe", False),
    ],
)
def test_combine(level, signals, ai_verdict, expected, disagree):
    final = verdict.combine(level, {"verdict": ai_verdict}, signals)
    assert final["verdict"] == expected and final["disagreement"] is disagree


@pytest.mark.parametrize(
    "level,signals,expected",
    [
        ("high", [], "phishing"),
        ("medium", [], "suspicious"),
        ("low", MEDIUM_SIGNAL, "suspicious"),  # a low score with a failed SPF is not "safe"
        ("low", [{"id": "x", "severity": "high"}], "suspicious"),
        ("low", LOW_SIGNAL, "safe"),
        ("low", [], "safe"),
    ],
)
def test_rules_only_verdict(level, signals, expected):
    assert verdict.combine(level, {"status": "skipped"}, signals)["verdict"] == expected


def test_cost_for_unknown_model_is_none():
    usage = SimpleNamespace(input_tokens=1, output_tokens=1, cache_read_input_tokens=0, cache_creation_input_tokens=0)
    assert verdict.cost_usd("some-future-model", usage) is None

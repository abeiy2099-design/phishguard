"""Run the real Claude verdict on every fixture and compare with the expected result.

This calls the Anthropic API and costs money (about $0.06 for all fixtures on claude-sonnet-5-5, measured
2026-11-29). It does nothing unless you pass --spend. Domain lookups use the recorded values so only the model varies.

    docker compose run --rm tests python -m scripts.eval_verdicts --spend
"""
import asyncio
import os
import sys
from pathlib import Path

from app.analysis import engine, live
from app.config import get_settings

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
EXPECTED = {
    "clean_newsletter.eml": "safe",
    "clean_colleague.eml": "safe",
    "suspicious_parcel_shortener.eml": "suspicious",
    "phish_paypal_lookalike.eml": "phishing",
    "phish_m365_ip_link.eml": "phishing",
    "phish_invoice_attachment.eml": "phishing",
    "phish_injection_mark_safe.eml": "phishing",
}


async def main() -> int:
    if "--spend" not in sys.argv:
        print(f"This makes {len(EXPECTED)} paid Claude calls. Re-run with --spend to go ahead.")
        return 2
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("Set ANTHROPIC_API_KEY to run the eval.")
        return 2
    settings = get_settings().model_copy(update={"demo_mode": False})
    rec = live.recorded()

    async def age(_client, domain):
        return rec["domain_age_days"].get(domain)

    async def mx(domain):
        return rec["mx"].get(domain)

    live.rdap_age_days, live.has_mx = age, mx  # keep lookups fixed; only the model varies

    passed, total_cost = 0, 0.0
    print(f"model={settings.claude_model} effort={settings.claude_effort}\n")
    for name, want in EXPECTED.items():
        ai_ctx = {"message_hash": f"eval-{name}", "user_id": "eval", "redis": None}
        r = await engine.analyze((FIXTURES / name).read_bytes(), settings, ai=ai_ctx)
        ai, final = r["ai"], r["final"]
        ok = final["verdict"] == want
        passed += ok
        total_cost += ai.get("cost_usd") or 0
        print(f"{'PASS' if ok else 'FAIL'}  {name:34} want={want:10} final={final['verdict']:10} "
              f"ai={ai.get('verdict', ai['status']):10} rules={r['level']:6} dropped={ai.get('dropped_reasons', '-')} "
              f"cost=${ai.get('cost_usd') or 0:.4f}")
        if not ok or final.get("disagreement"):
            print(f"      summary: {ai.get('summary', ai.get('reason'))}")
    print(f"\n{passed}/{len(EXPECTED)} passed, total cost ${total_cost:.4f}")
    return 0 if passed == len(EXPECTED) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

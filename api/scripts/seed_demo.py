"""Load the sample emails in api/fixtures into an existing account and queue their analyses.

    docker compose exec api python -m scripts.seed_demo you@example.com

Create the account first (the first sign-up on a fresh server becomes the admin). With DEMO_MODE=true nothing
leaves the server: domain lookups and AI verdicts come from the recorded samples.
"""
import asyncio
import hashlib
import sys
from pathlib import Path

from sqlalchemy import select

from app.analysis.parse import parse_message
from app.db import SessionLocal
from app.models import Analysis, User
from app.queue import open_pool

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


async def main(email: str) -> int:
    async with SessionLocal() as db:
        user = await db.scalar(select(User).where(User.email == email.strip().lower()))
        if user is None:
            print(f"No account for {email}. Sign up in the web app first, then run this again.")
            return 1
        rows = []
        for path in sorted(FIXTURES.glob("*.eml")):
            raw = path.read_bytes()
            parsed = parse_message(raw)
            rows.append(Analysis(
                user_id=user.id, source="upload", filename=path.name, raw_message=raw,
                message_hash=hashlib.sha256(raw).hexdigest(), subject=parsed.subject or None, from_addr=parsed.from_addr or None,
            ))
        db.add_all(rows)
        await db.commit()
    queue = await open_pool()
    try:
        for a in rows:
            await queue.enqueue_job("analyze", str(a.id))
    finally:
        await queue.aclose()
    print(f"Queued {len(rows)} sample analyses for {email}. Open the Analyses page to watch them finish.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(asyncio.run(main(sys.argv[1])))

from pathlib import Path

from app.analysis.parse import ParsedEmail, parse_message

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def mk(headers: dict[str, str] | None = None, body: str = "Hello", html: bool = False) -> ParsedEmail:
    """Build and parse a small message. Defaults to a clean, authenticated sender."""
    h = {
        "From": "Sam <sam@good.example>",
        "Subject": "Hi",
        "Authentication-Results": "mx.example; spf=pass; dkim=pass; dmarc=pass",
        **(headers or {}),
    }
    lines = [f"{k}: {v}" for k, v in h.items() if v is not None]
    ctype = "text/html" if html else "text/plain"
    raw = "\n".join(lines) + f"\nMIME-Version: 1.0\nContent-Type: {ctype}; charset=utf-8\n\n{body}\n"
    return parse_message(raw.encode())

"""Runtime configuration, read from the environment (or a local .env file)."""
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

# USD per 1M tokens (input, output). Thinking tokens bill as output.
PRICES = {
    "claude-opus-5-5": (4.00, 20.00),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-haiku-5-5": (0.10, 0.50),
}

DEFAULT_MODEL = os.getenv("DEMO_MODEL", "claude-opus-5-5")
if DEFAULT_MODEL not in PRICES:
    raise SystemExit(f"DEMO_MODEL must be one of {sorted(PRICES)}")

EFFORT = os.getenv("DEMO_EFFORT", "medium")
MAX_SPEND_USD = float(os.getenv("DEMO_MAX_SPEND_USD", "5"))

# Server-side refusal fallback: if the model declines on a safety classifier,
# the API re-runs the request on a fallback model. Only Opus 5.5 / Sonnet 5.5 here.
REFUSAL_FALLBACK = os.getenv("DEMO_REFUSAL_FALLBACK", "on").lower() == "on"
FALLBACK_CAPABLE = {"claude-opus-5-5", "claude-sonnet-5-5"}

# Per-session scratch files (e.g. the SQLite DB for LLM10).
RUNTIME_DIR = ROOT / "runtime"
RUNTIME_DIR.mkdir(exist_ok=True)

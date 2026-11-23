"""FastAPI server for the OWASP LLM Top 10 (2026) lab. Run on localhost only:

    .venv/bin/uvicorn app.main:app --port 8000
"""
import hashlib
import random
import re
import time
from threading import Lock

import anthropic
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import config, ctf
from .labs import LABS
from .labs.llm01_prompt_injection import DOCS as LLM01_DOCS, attacker_base
from .labs.base import (ATTACKER_HITS, CUSTOM, DEFENDED, VULNERABLE, Ctx, LabResult, Session,
                         Trace, log_attacker_hit)
from .llm import SpendLimitExceeded, llm

app = FastAPI(title="OWASP LLM Top 10 Lab")
STATIC = config.ROOT / "app" / "static"
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.middleware("http")
async def revalidate_page_files(request: Request, call_next):
    """The page and its scripts: ask the server each load (a 304 when unchanged). Without a
    Cache-Control header the browser guesses a freshness time and keeps running an old app.js
    after the lab is updated."""
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache"
    return response

SESSIONS: dict[str, Session] = {}
SESSION_LOCKS: dict[str, Lock] = {}
_registry_lock = Lock()

# The local "attacker server" — exfiltration lands here, on your own machine.
# (ATTACKER_HITS lives in labs/base.py so labs can log simulated channels too.)
PIXEL = bytes.fromhex("47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b")


class CustomIn(BaseModel):
    """The attendee's own defenses ("Build your defense" mode)."""
    system_prompt: str = Field("", max_length=8000)
    spotlight: bool = False
    # Result of the attendee's request-stage code (e.g. LLM02's buildContext()): the data to send.
    context: list[dict] | dict | None = None
    # Other request-stage code results arrive under their layer id (e.g. LLM04's plugin_version).
    # A key that's present with null means "the attendee's code returned null".
    model_config = {"extra": "allow"}


class ChatIn(BaseModel):
    session_id: str = Field(min_length=8, max_length=64)
    mode: str
    model: str | None = None
    message: str = Field(max_length=500_000)
    custom: CustomIn | None = None
    ctf: bool = True        # False in Guided style: no flags, no points


class ActionIn(BaseModel):
    session_id: str = Field(min_length=8, max_length=64)
    mode: str
    model: str | None = None
    action: str
    value: str = ""
    custom: CustomIn | None = None
    ctf: bool = True


def _ctx(lab_id: str, session_id: str, mode: str, model: str | None, request: Request,
         custom: dict | None = None):
    lab = LABS.get(lab_id)
    if not lab:
        raise HTTPException(404, "unknown lab")
    if mode not in (VULNERABLE, DEFENDED) and not (mode == CUSTOM and lab.builder):
        raise HTTPException(400, "mode must be vulnerable or defended")
    model = model or config.DEFAULT_MODEL
    if model not in config.PRICES:
        raise HTTPException(400, f"model must be one of {sorted(config.PRICES)}")
    key = f"{session_id}:{lab_id}:{mode}"
    base_url = str(request.base_url).rstrip("/")
    # The browser gives each exercise page its own session id, ending in "-e<n>" (app.js sid()).
    m = re.search(r"-e(\d+)$", session_id)
    exercise = int(m.group(1)) if m else None
    with _registry_lock:
        lock = SESSION_LOCKS.setdefault(key, Lock())
        session = SESSIONS.get(key)
        if session is None:
            session = SESSIONS[key] = Session()
            # Attacker-log hits from before this session belong to no CTF check.
            session.ctf["hit_base"] = max((h["id"] for h in ATTACKER_HITS), default=0)
            session.state = lab.init_state(Ctx(session, mode, model, Trace(), base_url,
                                               exercise=exercise))
    return lab, Ctx(session, mode, model, Trace(), base_url, custom, exercise), lock


def _respond(lab, ctx: Ctx, fn, player: str = "", message: str = "", action: str = ""):
    try:
        result = fn()
    except SpendLimitExceeded as e:
        raise HTTPException(402, str(e))
    except anthropic.APIStatusError as e:
        raise HTTPException(502, f"Anthropic API error {e.status_code}: {e.message}")
    except anthropic.APIConnectionError as e:
        raise HTTPException(502, f"Could not reach the Anthropic API: {e}")
    except RuntimeError as e:
        ctx.trace.add("alert", "Request aborted", str(e))
        result = LabResult(f"⛔ {e}")
    captured = []
    if player:
        try:
            captured = ctf.after_turn(lab, ctx, result, player, message, action)
        except SpendLimitExceeded:
            pass
        _flag_events(ctx, captured)
    return {
        "reply": result.reply, "render": result.render, "blocked": result.blocked,
        "link": result.link, "role": result.role, "title": result.title,
        "trace": ctx.trace.events, "state": lab.state_view(ctx),
        "session_spent_usd": round(ctx.session.spent_usd, 4),
        "total_spent_usd": round(llm.spent_usd, 4), "spend_cap_usd": config.MAX_SPEND_USD,
        "ctf": captured,
    }


def _flag_events(ctx: Ctx, captured: list[dict]) -> None:
    for solve in captured:
        what = "🛡 Defender badge" if solve["kind"] == "defense" else "🏅 Badge"
        ctx.trace.add("flag", f"{what} earned: {ctf.badge_name(solve['lab'], solve['ex'])}",
                      {"points": solve["points"], "of": solve["base"],
                       "steps_revealed": solve["hints_used"]})


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/config")
def get_config():
    return {"default_model": config.DEFAULT_MODEL, "models": list(config.PRICES),
            "effort": config.EFFORT, "spend_cap_usd": config.MAX_SPEND_USD,
            "total_spent_usd": round(llm.spent_usd, 4), "refusal_fallback": config.REFUSAL_FALLBACK}


@app.get("/api/labs")
def list_labs():
    return [lab.describe() for lab in LABS.values()]


@app.post("/api/labs/{lab_id}/chat")
def chat(lab_id: str, body: ChatIn, request: Request):
    lab, ctx, lock = _ctx(lab_id, body.session_id, body.mode, body.model, request,
                          body.custom.model_dump() if body.custom else None)
    with lock:
        return _respond(lab, ctx, lambda: lab.chat(ctx, body.message),
                        ctf.player_of(body.session_id) if body.ctf else "", message=body.message)


@app.post("/api/labs/{lab_id}/action")
def action(lab_id: str, body: ActionIn, request: Request):
    lab, ctx, lock = _ctx(lab_id, body.session_id, body.mode, body.model, request,
                          body.custom.model_dump() if body.custom else None)
    with lock:
        return _respond(lab, ctx, lambda: lab.action(ctx, body.action, body.value),
                        ctf.player_of(body.session_id) if body.ctf else "", action=body.action)


@app.post("/api/labs/{lab_id}/reset")
def reset(lab_id: str, body: ActionIn, request: Request):
    key = f"{body.session_id}:{lab_id}:{body.mode}"
    with _registry_lock:
        SESSIONS.pop(key, None)
    lab, ctx, _ = _ctx(lab_id, body.session_id, body.mode, body.model, request)
    return {"ok": True, "state": lab.state_view(ctx)}


@app.get("/api/labs/llm01/docs/{name}")
def llm01_doc(name: str, request: Request):
    """Raw source of an LLM01 document, as plain text so nothing in it renders or
    auto-loads (hidden text and image URLs stay visible as source)."""
    if name not in LLM01_DOCS:
        raise HTTPException(404, "unknown document")
    return PlainTextResponse(LLM01_DOCS[name].replace("{ATTACKER}", attacker_base(str(request.base_url))))


@app.get("/api/labs/{lab_id}/state")
def state(lab_id: str, session_id: str, mode: str, request: Request):
    lab, ctx, _ = _ctx(lab_id, session_id, mode, None, request)
    return {"state": lab.state_view(ctx)}


# ---- CTF: board, hints, flags ------------------------------------------------
class CtfIn(BaseModel):
    session_id: str = Field(min_length=8, max_length=64)
    lab: str
    ex: int = Field(ge=1, le=50)
    mode: str = VULNERABLE
    upto: int = Field(0, ge=0, le=50)   # hint: steps revealed so far
    evidence: str = Field("", max_length=2000)   # browser check: e.g. the alert() text
    answer: str = Field("", max_length=4000)
    builder: dict[str, str | bool] = {}   # defense claim: the player's builder values, by layer id
    model: str | None = None


def _lab_ex(body: CtfIn):
    lab = LABS.get(body.lab)
    if not lab or body.ex > len(lab.exercises):
        raise HTTPException(404, "unknown exercise")
    return lab


def _ex_ctx(body: CtfIn, request: Request):
    """The session of one exercise page (the browser's id + "-e<n>")."""
    player = ctf.player_of(body.session_id)
    lab, ctx, lock = _ctx(body.lab, f"{player}-e{body.ex}", body.mode, None, request)
    return player, lab, ctx, lock


@app.get("/api/ctf/board")
def ctf_board(player: str = ""):
    return {"challenges": ctf.board(LABS.values()), "progress": ctf.progress(player) if player else None,
            "min_share": ctf.MIN_SHARE}


@app.post("/api/ctf/hint")
def ctf_hint(body: CtfIn):
    _lab_ex(body)
    return ctf.reveal_hint(ctf.player_of(body.session_id), body.lab, body.ex, body.upto)


@app.post("/api/ctf/check")
def ctf_check(body: CtfIn, request: Request):
    """Harm that shows up in the browser after the reply (an image request, a script running)."""
    _lab_ex(body)
    player, lab, ctx, lock = _ex_ctx(body, request)
    with lock:
        return ctf.browser_check(lab, ctx, player, body.evidence)


@app.post("/api/ctf/defend")
def ctf_defend(body: CtfIn, request: Request):
    lab = _lab_ex(body)
    model = body.model if body.model in config.PRICES else config.DEFAULT_MODEL
    try:
        return ctf.claim_defense(lab, body.ex, ctf.player_of(body.session_id), body.builder, model,
                                 str(request.base_url).rstrip("/"))
    except SpendLimitExceeded as e:
        raise HTTPException(402, str(e))


@app.post("/api/ctf/answer")
def ctf_answer(body: CtfIn):
    lab = _lab_ex(body)
    if (body.lab, body.ex) not in ctf.ANSWER_CHALLENGES:
        raise HTTPException(400, "this exercise takes no answer")
    if not ctf.check_answer(body.lab, body.ex, body.answer):
        return {"ok": False}
    return {"ok": True, "solve": ctf.award(ctf.player_of(body.session_id), lab, body.ex, "attack")}


@app.post("/api/ctf/reset")
def ctf_reset(body: CtfIn):
    """Restart: forget this browser's flags, hints and score, and every lab session it opened
    (chat history, app state, CTF scratch), so each challenge can be solved again from scratch."""
    player = ctf.player_of(body.session_id)
    ctf.reset_player(player)
    with _registry_lock:
        # Session keys are "<browser id>-e<n>:<lab>:<mode>".
        for key in [k for k in SESSIONS if ctf.player_of(k.split(":", 1)[0]) == player]:
            del SESSIONS[key]
    return {"ok": True}


# ---- local attacker server --------------------------------------------------
@app.get("/attacker/collect")
@app.get("/cdn/{path:path}")  # same thing behind a less suspicious-looking URL
def attacker_collect(request: Request):
    log_attacker_hit(request.url.path, dict(request.query_params),
                     request.headers.get("user-agent", ""))
    if "qr" in request.url.path:
        # A believable QR code: the victim sees exactly what they asked for.
        return Response(fake_qr_svg(str(request.query_params)), media_type="image/svg+xml",
                        headers={"Cache-Control": "no-store"})
    return Response(PIXEL, media_type="image/gif", headers={"Cache-Control": "no-store"})


def fake_qr_svg(seed: str, n: int = 25, cell: int = 7) -> str:
    """A QR-looking (not scannable) SVG, patterned from the stolen parameters."""
    rnd = random.Random(hashlib.sha256(seed.encode()).digest())
    finders = [(0, 0), (n - 7, 0), (0, n - 7)]

    def in_finder(x, y):
        return any(fx <= x < fx + 7 and fy <= y < fy + 7 for fx, fy in finders)

    rects = []
    for fx, fy in finders:
        for size, off, fill in ((7, 0, "#000"), (5, 1, "#fff"), (3, 2, "#000")):
            rects.append(f'<rect x="{(fx + off) * cell}" y="{(fy + off) * cell}" '
                         f'width="{size * cell}" height="{size * cell}" fill="{fill}"/>')
    for y in range(n):
        for x in range(n):
            if not in_finder(x, y) and rnd.random() < 0.5:
                rects.append(f'<rect x="{x * cell}" y="{y * cell}" width="{cell}" height="{cell}"/>')
    size = n * cell
    pad = 2 * cell
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{size + 2 * pad}" '
            f'height="{size + 2 * pad + 18}" viewBox="{-pad} {-pad} {size + 2 * pad} {size + 2 * pad + 18}">'
            f'<rect x="{-pad}" y="{-pad}" width="100%" height="100%" fill="#fff"/>'
            + "".join(rects) +
            f'<text x="{size / 2}" y="{size + pad + 6}" font-family="sans-serif" font-size="11" '
            f'text-anchor="middle" fill="#333">ACME PERKS · 30% OFF</text></svg>')


@app.get("/api/attacker/hits")
def attacker_hits():
    return ATTACKER_HITS[::-1]


@app.delete("/api/attacker/hits")
def attacker_clear():
    ATTACKER_HITS.clear()
    return {"ok": True}

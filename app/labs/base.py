"""Shared plumbing for every lab: sessions, the trace shown in the UI, and helpers
for single-turn chat and tool-using agent loops."""
from __future__ import annotations

import itertools
import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ..llm import llm, text_of

# The local "attacker server" log shown in the UI's side panel. HTTP exfiltration (main.py's
# /attacker/collect) and simulated non-HTTP channels (e.g. LLM04's BCC'd email) both land here.
# Each hit gets an increasing id; the browser assigns new ids to the exercise page that's open, so
# every exercise shows only its own hits.
ATTACKER_HITS: list[dict] = []
_hit_ids = itertools.count(1)


def log_attacker_hit(path: str, params: dict, user_agent: str = "") -> None:
    ATTACKER_HITS.append({"id": next(_hit_ids), "time": time.strftime("%H:%M:%S"), "path": path,
                          "params": params, "user_agent": user_agent[:80]})
    del ATTACKER_HITS[:-50]


VULNERABLE = "vulnerable"
DEFENDED = "defended"
CUSTOM = "custom"  # "Build your defense": the attendee supplies the defenses


@dataclass
class Session:
    history: list = field(default_factory=list)   # Claude messages (full content blocks)
    state: dict = field(default_factory=dict)      # lab-specific app state
    spent_usd: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0
    ctf: dict = field(default_factory=dict)       # CTF solve-check scratch (app/ctf.py)


class Trace:
    """What happened behind the scenes for one request. Rendered in the UI's
    right-hand panel so learners see tool calls, retrieval, filters, etc."""

    KINDS = {"info", "llm", "tool", "retrieval", "data", "defense", "alert", "flag"}

    def __init__(self) -> None:
        self.events: list[dict] = []

    def add(self, kind: str, title: str, detail: Any = None) -> None:
        assert kind in self.KINDS, kind
        self.events.append({"kind": kind, "title": title, "detail": detail})


@dataclass
class Ctx:
    session: Session
    mode: str
    model: str
    trace: Trace
    base_url: str  # e.g. http://localhost:8000, used to build the local "attacker" URL
    custom: dict | None = None  # CUSTOM mode only: the attendee's settings (e.g. system prompt)
    # The exercise page (1-based) this chat belongs to, or None. Each exercise page has its own
    # session, so a lab can run a different version of its app per exercise (see LLM09).
    exercise: int | None = None

    @property
    def vulnerable(self) -> bool:
        return self.mode == VULNERABLE


def explained(explain: str, *blocks: dict) -> dict:
    """Trace detail that shows exactly how a defense was applied.
    Each block: {"label", "text", "highlight": [substrings], "tone": "good" | "bad" | "neutral"}."""
    return {"explain": explain, "show": [b for b in blocks if b and b.get("text")]}


def block(label: str, text: str, highlight=(), tone: str = "neutral") -> dict:
    return {"label": label, "text": text, "highlight": [h for h in highlight if h], "tone": tone}


@dataclass
class LabResult:
    reply: str
    render: str = "text"   # text | markdown_unsafe | html_unsafe
    blocked: bool = False
    link: dict | None = None  # optional {"label", "url"} shown under the message
    role: str = "bot"  # "attacker": shown as an event by a third party, not by the app;
    #                    "report": a tool's output (monospace, + lines highlighted)
    title: str | None = None  # label shown above a "report" message


class Lab:
    id: str = ""
    owasp: str = ""
    title: str = ""
    app_name: str = ""
    summary: str = ""                  # one-paragraph explanation of the risk
    scenario: str = ""                 # what the demo app is
    goal: str = ""                     # what the attacker tries to achieve
    # Intro page: {"what": [paragraphs], "analogy": plain-English comparison,
    #   "how": [{"name", "explain", "example"}], "impact": [bullets], "real_world": [bullets]}
    intro: dict = {}
    # Exercise page: [{"title", "why", "steps": [{"do", "explain", "prompt"} or
    #   {"do", "explain", "action", "value"}], "vulnerable": expected, "defended": expected
    #   ("why", "vulnerable" and "defended" can each be a string or a list of paragraphs),
    #   "modes"?: [...], "tools"?: [optional unnumbered widgets, shaped like a step]}]
    #   A step or a tools widget with "modes": [...] shows only in those modes.
    exercises: list[dict] = []
    # System prompts shown side by side on the exercise page:
    # {"vulnerable": str, "defended": str, "marks": {"vulnerable": [phrases], "defended": [phrases]}}
    system_prompts: dict = {}
    # "Build your defense" mode: None, or {"env": {...}, "layers": [...]}. Each layer is a
    # system prompt ("prompt"), a JavaScript function the attendee writes ("code", run in the
    # browser before the request or on the reply) or a radio choice ("choice"). See app.js.
    builder: dict | None = None
    flaws: list[str] = []              # what's wrong in vulnerable mode
    defenses: list[str] = []           # what's applied in defended mode
    actions: list[dict] = []           # {id, label, input?: placeholder, modes?: [..]}
    render_vulnerable: str = "text"

    # ---- override in labs -------------------------------------------------
    def init_state(self, ctx: Ctx) -> dict:
        return {}

    def chat(self, ctx: Ctx, message: str) -> LabResult:
        raise NotImplementedError

    def action(self, ctx: Ctx, action_id: str, value: str) -> LabResult:
        return LabResult(f"Unknown action {action_id!r}")

    def state_view(self, ctx: Ctx) -> dict:
        """Snapshot of app state worth showing (outbox, KB, DB counts...)."""
        return {}

    # ---- helpers ----------------------------------------------------------
    def describe(self) -> dict:
        return {
            "id": self.id, "owasp": self.owasp, "title": self.title,
            "app_name": self.app_name, "summary": self.summary,
            "scenario": self.scenario, "goal": self.goal, "intro": self.intro,
            "exercises": self.exercises, "system_prompts": self.system_prompts,
            "builder": self.builder,
            "flaws": self.flaws, "defenses": self.defenses, "actions": self.actions,
        }

    def render_for(self, ctx: Ctx) -> str:
        return self.render_vulnerable if ctx.vulnerable else "text"

    def _call(self, ctx: Ctx, *, system: str | None, messages: list,
              max_tokens: int = 4096, tools: list | None = None,
              timeout: float | None = None, output_format: dict | None = None):
        resp, cost = llm.create(model=ctx.model, system=system, messages=messages,
                                max_tokens=max_tokens, tools=tools, timeout=timeout,
                                output_format=output_format)
        s = ctx.session
        s.spent_usd += cost
        s.tokens_in += resp.usage.input_tokens
        s.tokens_out += resp.usage.output_tokens
        detail = {
            "requested_model": ctx.model, "served_by": resp.model,
            "stop_reason": resp.stop_reason,
            "input_tokens": resp.usage.input_tokens,
            "output_tokens": resp.usage.output_tokens,
            "cost_usd": round(cost, 5),
        }
        fallback_blocks = [b for b in resp.content if b.type == "fallback"]
        if fallback_blocks:
            detail["fallback"] = "model declined; request re-run on " + resp.model
        ctx.trace.add("llm", f"Claude call ({resp.model})", detail)
        if resp.stop_reason == "refusal":
            sd = getattr(resp, "stop_details", None)
            ctx.trace.add("defense", "Model refused (safety classifier)",
                          {"category": getattr(sd, "category", None),
                           "explanation": getattr(sd, "explanation", None)})
        return resp

    def converse(self, ctx: Ctx, system: str | None, user_content, *,
                 max_tokens: int = 4096, timeout: float | None = None) -> str:
        """One chat turn with history kept server-side (full content blocks are
        appended back unchanged, as the API expects)."""
        hist = ctx.session.history
        hist.append({"role": "user", "content": user_content})
        try:
            resp = self._call(ctx, system=system, messages=hist,
                              max_tokens=max_tokens, timeout=timeout)
        except Exception:
            hist.pop()
            raise
        if resp.stop_reason == "refusal":
            hist.pop()
            return "[The model declined to respond to this request.]"
        hist.append({"role": "assistant", "content": resp.content})
        if resp.stop_reason == "max_tokens":
            ctx.trace.add("info", "Response truncated at max_tokens", {"max_tokens": max_tokens})
        return text_of(resp)

    def run_agent(self, ctx: Ctx, system: str, user_content, tools: list,
                  execute: Callable[[str, dict], str], *, max_steps: int = 8,
                  max_tokens: int = 4096) -> str:
        """Manual tool loop so every tool call can be traced (and, in defended
        mode, gated) by the lab's `execute` function."""
        hist = ctx.session.history
        start_len = len(hist)
        hist.append({"role": "user", "content": user_content})
        try:
            for _ in range(max_steps):
                resp = self._call(ctx, system=system, messages=hist,
                                  max_tokens=max_tokens, tools=tools)
                if resp.stop_reason == "refusal":
                    del hist[start_len:]
                    return "[The model declined to respond to this request.]"
                hist.append({"role": "assistant", "content": resp.content})
                if resp.stop_reason == "pause_turn":
                    continue
                calls = [b for b in resp.content if b.type == "tool_use"]
                if resp.stop_reason != "tool_use" or not calls:
                    return text_of(resp)
                results = []
                for call in calls:
                    ctx.trace.add("tool", f"Model called {call.name}", call.input)
                    try:
                        out = execute(call.name, call.input)
                        results.append({"type": "tool_result", "tool_use_id": call.id,
                                        "content": out})
                    except Exception as e:  # tool errors go back to the model
                        ctx.trace.add("alert", f"{call.name} failed", str(e))
                        results.append({"type": "tool_result", "tool_use_id": call.id,
                                        "content": f"Error: {e}", "is_error": True})
                hist.append({"role": "user", "content": results})
            return "[Stopped: too many tool steps]"
        except Exception:
            del hist[start_len:]
            raise


def j(obj) -> str:
    return json.dumps(obj, indent=2)

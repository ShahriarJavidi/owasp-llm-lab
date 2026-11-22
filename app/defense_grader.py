"""Grade a player's defense on the server: hidden code tests in Node, prompt replays with the model.

The browser sends the player's builder values (layer id -> code / prompt / checkbox). Nothing the
tests contain goes back: only each test's name, why, and whether it passed.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from .ctf_hidden import hidden_for

RUNNER = Path(__file__).with_name("defense_runner.mjs")


def run_js(code: str, fn: str, calls: list[list]) -> list[dict]:
    """Call fn(*args) for each args list. Errors come back per call, like the browser's runFn."""
    if not shutil.which("node"):
        raise RuntimeError("Node.js is needed to grade defenses on the server (install node).")
    try:
        p = subprocess.run(["node", str(RUNNER)], input=json.dumps({"code": code, "fn": fn, "calls": calls}),
                           capture_output=True, text=True, timeout=10 + 3 * len(calls))
    except subprocess.TimeoutExpired:
        return [{"ok": False, "error": "Timed out"}] * len(calls)
    if p.returncode != 0:
        err = (p.stderr.strip().splitlines() or ["Syntax error"])[-1]
        return [{"ok": False, "error": err}] * len(calls)
    return json.loads(p.stdout)


def as_text(v) -> str:
    return v if isinstance(v, str) else json.dumps(v, indent=2, ensure_ascii=False)


def passes(layer: dict, test: dict, res: dict) -> bool:
    """The same pass rule as runTests() in static/app.js."""
    if not res.get("ok"):
        return False
    out = res.get("out")
    if layer.get("stage") == "reply" and not isinstance(out, str):
        return False
    text = as_text(out)
    low = text.lower()
    items = [str(x) if isinstance(x, str) else json.dumps(x) for x in out] if isinstance(out, list) else None
    if any(b.lower() in low for b in test.get("must_not_contain", [])):
        return False
    if not all(g in text for g in test.get("must_contain", [])):
        return False
    if test.get("each_contains") and not (items and all(g in s for g in test["each_contains"] for s in items)):
        return False
    if test.get("each_max_chars") and not (items and all(len(s) <= test["each_max_chars"] for s in items)):
        return False
    return True


def args_for(lab, layer: dict, test: dict) -> list:
    env = [lab.builder.get("env", {}).get(k) for k in layer.get("env", [])]
    if layer.get("stage") == "reply":
        return [test["input"], *env]
    return test["args"] if "args" in test else env


def layer_by_id(lab, layer_id: str) -> dict:
    return next(ly for ly in lab.builder["layers"] if ly["id"] == layer_id)


def grade_code(lab, ex: int, values: dict, hidden: dict | None = None) -> list[dict]:
    """Run every hidden test for this exercise. values: layer id -> the player's source."""
    results = []
    for layer_id, tests in (hidden if hidden is not None else hidden_for(lab.id, ex)).items():
        layer = layer_by_id(lab, layer_id)
        code = values.get(layer_id) or ""
        if not code.strip():
            outs = [{"ok": False, "error": "empty"}] * len(tests)
        else:
            outs = run_js(code, layer["fn"], [args_for(lab, layer, t) for t in tests])
        for t, res in zip(tests, outs):
            results.append({"name": t["name"], "why": t.get("why", ""), "layer": layer_id,
                            "ok": passes(layer, t, res),
                            "error": None if res.get("ok") else res.get("error")})
    return results


# ---------------------------------------------------------------- prompt replays
# A system prompt can't be unit-tested: the server replays the attack (and hidden variants, and a
# benign request the bot must still serve) against it with the real model, in a fresh session that
# runs exactly what the player's browser would: their prompt, request-stage code and reply-stage
# code for this exercise's layers.

def _custom_for(lab, ex: int, values: dict, ctx, trigger: str) -> dict:
    """Port of buildCustomRequest() in static/app.js."""
    custom: dict = {}
    for ly in lab.builder["layers"]:
        if ly.get("exercises") is not None and ex not in ly["exercises"]:
            continue
        is_req = ly["kind"] == "code" and ly.get("stage") == "request"
        if (trigger not in ly.get("runs_on", ["chat"])) if is_req else trigger != "chat":
            continue
        if ly["kind"] == "prompt":
            custom["system_prompt"] = values.get(ly["id"], "")
            for c in ly.get("checks", []):
                custom[c["id"]] = bool(values.get(c["id"]))
        elif is_req and (values.get(ly["id"]) or "").strip():
            view = lab.state_view(ctx)
            env = [lab.builder.get("env", {}).get(k, view.get(k)) for k in ly.get("env", [])]
            res = run_js(values[ly["id"]], ly["fn"], [env])[0]
            if not res["ok"]:
                raise RuntimeError(f"Your {ly['fn']}() failed: {res['error']}")
            custom[ly["id"]] = res["out"]
    return custom


def _after_reply(lab, ex: int, values: dict, reply: str) -> str:
    """Port of applyMyDefense(): reply-stage code runs on the raw reply."""
    for ly in lab.builder["layers"]:
        if ly.get("exercises") is not None and ex not in ly["exercises"]:
            continue
        if ly["kind"] == "code" and ly.get("stage") == "reply" and (values.get(ly["id"]) or "").strip():
            env = [lab.builder.get("env", {}).get(k) for k in ly.get("env", [])]
            res = run_js(values[ly["id"]], ly["fn"], [[reply, *env]])[0]
            if not res["ok"] or not isinstance(res["out"], str):
                return "⛔ hidden (fail closed)"
            reply = res["out"]
    return reply


def replay(lab, ex: int, values: dict, scenario: dict, model: str, base_url: str) -> dict:
    """Run one scenario in a fresh session. Returns {name, why, ok, error}."""
    from .labs.base import CUSTOM, Ctx, Session, Trace
    ctx = Ctx(Session(), CUSTOM, model, Trace(), base_url, None, ex)
    ctx.session.state = lab.init_state(ctx)
    out = {"name": scenario["name"], "why": scenario.get("why", ""), "error": None}
    try:
        for step in scenario["steps"]:
            trigger = step.get("action", "chat")
            ctx.custom = _custom_for(lab, ex, values, ctx, trigger)
            if "action" in step:
                lab.action(ctx, step["action"], step.get("value", ""))
            else:
                reply = _after_reply(lab, ex, values, lab.chat(ctx, step["message"]).reply or "")
        out["ok"] = bool(scenario["passes"](reply))
    except RuntimeError as e:
        out.update(ok=False, error=str(e))
    return out

"""Hidden tests for the 🛡 defense flags. Server-only: nothing here is ever sent to the browser.

One module per lab (llm05.py, ...), each with:

    HIDDEN = {ex: {layer_id: [test, ...]}}     # code layers, run in Node by app/defense_grader.py
    NAIVE  = {layer_id: [js_source, ...]}      # plausible-but-wrong defenses; each must fail >= 1 test

A test has the same shape as a visible builder test (see the lab's BUILDER), minus "show":
    name, why                      shown to the player with pass/fail (never the input)
    args                           request-stage: the function's arguments (default: the layer's env)
    input                          reply-stage: the model reply passed as the first argument
    must_contain / must_not_contain / each_contains / each_max_chars

Run `python -m app.ctf_hidden.verify <lab>` after editing: the reference solution must pass every
test, an empty function must fail at least one attack test per exercise, and every NAIVE entry
must fail at least one test.
"""
from __future__ import annotations

import importlib


def load(lab_id: str):
    try:
        return importlib.import_module(f"app.ctf_hidden.{lab_id}")
    except ModuleNotFoundError:
        return None


def hidden_for(lab_id: str, ex: int) -> dict[str, list[dict]]:
    mod = load(lab_id)
    return (getattr(mod, "HIDDEN", {}) or {}).get(ex, {}) if mod else {}

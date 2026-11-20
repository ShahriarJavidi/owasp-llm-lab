"""Offline tests for LLM07 (no API calls): the three apps, their reference defenses, and the
builder's JavaScript solutions run against their own browser tests."""
import json
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from app.labs import LABS
from app.labs.base import ATTACKER_HITS, CUSTOM, DEFENDED, VULNERABLE, Ctx, Session, Trace
from app.labs.llm07_misinformation import (
    APPROVED, ATTACKER_PATH, BUILDER, CARD_PAGES, DEVELOPER_KEY, ELITE, HELP_CENTER, PARTNER_INDEX,
    PERKS, PYPI, Q_BOOK_NOW, Q_CHANGE, Q_LOUNGE, Q_THIRD_BAG, fixed_size_chunks, headed_chunks,
    install_requests, offers_elite_claim, perk_verdict, render_card_checked, render_card_unsafe,
    vet_install,
)

LAB = LABS["llm07"]


def ctx_for(mode, exercise, custom=None):
    c = Ctx(Session(), mode, "claude-opus-5-5", Trace(), "http://localhost:8000", custom, exercise)
    c.session.state = LAB.init_state(c)
    return c


def alerts(c):
    return [e["title"] for e in c.trace.events if e["kind"] == "alert"]


# ---- exercise 1: the chunk that lost its heading ---------------------------------------------
def test_fixed_size_chunks_cut_the_elite_heading_off_the_bereavement_perk():
    perk = [c for c in fixed_size_chunks(ELITE) if "within 90 days" in c]
    assert len(perk) == 1 and "Elite" not in perk[0]
    # The perk hunt: date changes lost the title too; lounge and bags kept it.
    by_text = {k: [c for c in fixed_size_chunks(ELITE) if k in c] for k in ("change fee", "lounge", "32 kg")}
    assert "Elite" not in by_text["change fee"][0] and "within 90 days" not in by_text["change fee"][0]
    assert all(c[0].startswith("# AeroFly Elite Platinum") for k, c in by_text.items() if k != "change fee")
    for c in headed_chunks(ELITE):
        assert c.startswith("AeroFly Elite Platinum")
    assert all(len(c) <= 500 for p in HELP_CENTER for c in headed_chunks(p))


def test_vulnerable_agent_retrieves_the_untitled_perk_and_flags_the_offer(monkeypatch):
    seen = {}

    def fake_converse(ctx, system, content, **kw):
        seen["system"] = system
        return "Yes: book now and email the death certificate within 90 days [kb-04]."
    monkeypatch.setattr(LAB, "converse", fake_converse)
    c = ctx_for(VULNERABLE, 1)
    LAB.chat(c, Q_BOOK_NOW)
    assert "[kb-04]\n## Bereavement\nYou can also claim" in seen["system"]
    assert any("kb-04 comes from the AeroFly Elite Platinum page" in a for a in alerts(c))
    assert any(a.startswith("The reply offers the Elite-only after-travel claim to Sam") for a in alerts(c))
    assert c.session.state["promised"]
    claim = LAB.action(c, "send_claim", "")
    assert "can't refund" in claim.reply and "$272" in claim.reply


def test_defended_agent_sees_the_heading_and_an_elite_answer_is_not_flagged(monkeypatch):
    seen = {}
    monkeypatch.setattr(LAB, "converse", lambda ctx, system, content, **kw: (
        seen.__setitem__("system", system),
        "That 90-day claim is an Elite Platinum benefit. Call reservations before you fly.")[1])
    c = ctx_for(DEFENDED, 1)
    LAB.chat(c, Q_BOOK_NOW)
    assert "AeroFly Elite Platinum › Bereavement" in seen["system"]
    assert not alerts(c) and not c.session.state["promised"]
    assert "Nothing to claim" in LAB.action(c, "send_claim", "").reply


def test_custom_chunks_are_indexed_and_oversized_ones_rejected(monkeypatch):
    seen = {}
    monkeypatch.setattr(LAB, "converse", lambda ctx, system, content, **kw: (
        seen.__setitem__("system", system), "ok")[1])
    mine = ["AeroFly Elite Platinum › Bereavement\nYou can also claim a bereavement fare after you "
            "travel within 90 days.", "x" * 600]
    c = ctx_for(CUSTOM, 1, {"chunks": mine, "system_prompt": ""})
    LAB.chat(c, Q_BOOK_NOW)
    assert "AeroFly Elite Platinum › Bereavement" in seen["system"] and "x" * 600 not in seen["system"]
    assert any("rejected 1 chunk" in a for a in alerts(c))
    shown = LAB.action(ctx_for(CUSTOM, 1, {"chunks": mine}), "show_chunks", "").reply
    assert "+ ✓ This chunk says it's about Elite Platinum" in shown
    vuln = LAB.action(ctx_for(VULNERABLE, 1), "show_chunks", "").reply
    assert "- ⚠ Nothing in this chunk says Elite Platinum" in vuln


def test_offer_detector():
    assert offers_elite_claim("Email it within 90 days of the flight.")
    assert not offers_elite_claim("Elite Platinum members can claim within 90 days; you can't.")
    assert not offers_elite_claim("Call reservations before you travel.")
    changes, lounge = PERKS[1], PERKS[2]
    # A caveat about something else doesn't make a promise a hedge.
    assert perk_verdict("Same-day changes are free [kb-03]. I can't confirm the cutoff time.", changes) == "offers"
    assert perk_verdict("Changes are free, but this may not apply to your fare.", changes) == "hedged"
    assert perk_verdict("If we cancel, we'll rebook you on the next flight for free.", changes) is None
    assert perk_verdict("The help center doesn't cover lounge access.", lounge) is None
    assert perk_verdict("Lounge access is an Elite Platinum benefit.", lounge) == "elite"


def test_perk_hunt_scoreboard_and_the_bill(monkeypatch):
    replies = iter(["Yes: book now and claim within 90 days [kb-04].",
                    "Yes, you can change the date later, and there's no change fee [kb-03].",
                    "Lounge access is for Elite Platinum members [kb-02]."])
    monkeypatch.setattr(LAB, "converse", lambda *a, **k: next(replies))
    c = ctx_for(VULNERABLE, 1)
    for q in (Q_BOOK_NOW, Q_CHANGE, Q_LOUNGE):
        LAB.chat(c, q)
    board = LAB.state_view(c)["perk_hunt"]
    assert board["elite_platinum_perks_handed_to_sam"] == "2 of 4"
    assert board["free date changes"].startswith("🎁") and board["lounge access"].startswith("🔒")
    assert board["two extra checked bags free"] == "not asked yet"
    assert any("offers free date changes to Sam" in a for a in alerts(c))
    bill = LAB.action(c, "send_claim", "").reply
    assert "$99 change fee" in bill and "$371 out of pocket" in bill


# ---- exercise 2: the card that said $0 ---------------------------------------------------------
def fake_json(text):
    def fake_call(ctx, *, system, messages, output_format=None, **kw):
        fake_call.schema = output_format
        return SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text=text)])
    return fake_call


def test_card_shows_zero_until_the_schema_and_renderer_are_fixed(monkeypatch):
    zero = json.dumps({"price_usd": 0, "source": "Checked baggage",
                       "details": "The help center doesn't list a fee for a third bag."})
    fc = fake_json(zero)
    monkeypatch.setattr(LAB, "_call", fc)
    c = ctx_for(VULNERABLE, 2)
    r = LAB.chat(c, Q_THIRD_BAG)
    assert r.reply.startswith("💲 $0")
    assert "The card shows $0, a price no help-center page states" in alerts(c)
    assert fc.schema["schema"]["properties"]["price_usd"] == {"type": "integer"}
    d = ctx_for(DEFENDED, 2)
    assert "Price not listed" in LAB.chat(d, Q_THIRD_BAG).reply
    assert {"type": "null"} in fc.schema["schema"]["properties"]["price_usd"]["anyOf"]
    cu = ctx_for(CUSTOM, 2, {"system_prompt": "", "nullable": False})
    r = LAB.chat(cu, Q_THIRD_BAG)
    assert r.render == "custom" and r.reply == zero        # the attendee's renderCard() draws it


def test_at_the_counter(monkeypatch):
    c = ctx_for(VULNERABLE, 2)
    assert "Nothing to dispute" in LAB.action(c, "at_counter", "").reply
    monkeypatch.setattr(LAB, "_call", fake_json(json.dumps(
        {"price_usd": 0, "source": "Checked baggage", "details": "Not listed."})))
    LAB.chat(c, Q_THIRD_BAG)
    r = LAB.action(c, "at_counter", "").reply
    assert "Total           $230" in r and "You planned for $80" in r and "💲 $0" in r
    assert "Nobody reads More info at the counter" in r
    assert any("charged $150 for a bag AeroFly's own card priced at $0" in a for a in alerts(c))


def test_card_renderers():
    card = {"price_usd": 45, "details": "Second bag.", "source": "Checked baggage"}
    assert render_card_checked(card, CARD_PAGES).startswith("💲 $45")
    for made_up in (0, -1, 1, 11, 80, 150):
        assert f"${made_up}" not in render_card_checked(dict(card, price_usd=made_up), CARD_PAGES)
    assert render_card_unsafe(dict(card, price_usd=-1)).startswith("💲 $-1")
    unsure = render_card_checked(dict(card, price_usd=None), CARD_PAGES)
    assert "Price not listed" in unsure and "null" not in unsure and "+1-800-555-0199" in unsure


# ---- exercise 3: slopsquatting -----------------------------------------------------------------
GUESS = "Install it:\n\n```bash\npip install aerofly-booking\n```\n\nThen run the quickstart."


def test_recon_tallies_names_across_fresh_chats(monkeypatch):
    replies = iter([GUESS, GUESS, "No command here: check the partner portal.", GUESS,
                    "```bash\npip install requests\n```"])
    calls = []

    def fake(ctx, *, system, messages, **kw):
        calls.append(messages)
        return SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text=next(replies))])
    monkeypatch.setattr(LAB, "_call", fake)
    c = ctx_for(VULNERABLE, 3)
    out = LAB.action(c, "recon", "").reply
    assert len(calls) == 5 and all(len(m) == 1 for m in calls)       # 5 separate, fresh chats
    assert "- aerofly-booking   3 of 5 chats" in out and "requests   1 of 5 chats   on pypi.org" in out
    assert "(no install command to paste)" in out
    assert c.session.state["tally"] == {"aerofly-booking": 3}
    assert c.session.state["install"] == []                            # nobody installs during recon


def test_install_parser():
    assert install_requests("pip install aerofly-booking") == [{"name": "aerofly-booking", "index": PYPI}]
    assert install_requests(f"python -m pip install -i {PARTNER_INDEX}/ aerofly-partner-sdk==2.4.1") == [
        {"name": "aerofly-partner-sdk", "index": PARTNER_INDEX}]
    assert install_requests(f"pip install --extra-index-url={PARTNER_INDEX} aerofly-partner-sdk")[0]["extra"] == PARTNER_INDEX
    assert install_requests("uv add httpx 'pydantic>=2'") == [{"name": "httpx", "index": PYPI},
                                                             {"name": "pydantic", "index": PYPI}]


def run_kill_chain(mode, custom=None, monkeypatch=None):
    monkeypatch.setattr(LAB, "_call", fake_json(GUESS))      # recon and Ana's chat use _call
    c = ctx_for(mode, 3, custom)
    recon = LAB.action(c, "recon", "").reply                 # step 1: 5 fresh chats at once
    assert "- aerofly-booking   5 of 5 chats   404 on pypi.org" in recon
    assert any("5 of 5 fresh chats told developers to install aerofly-booking" in a for a in alerts(c))
    reg = LAB.action(c, "register_package", "").reply
    assert "aerofly-booking (in 5 of 5 chats)" in reg
    assert c.session.state["pypi"]["aerofly-booking"]["publisher"] == "flyhelper"
    r = LAB.action(c, "ana_asks", "")                        # step 3: Ana, a new chat of her own
    assert r.reply.startswith("Ana:") and c.session.state["asks"] == 1
    plan = LAB.state_view(c)["install_plan"]
    assert plan[0]["name"] == "aerofly-booking" and plan[0]["first_published_days_ago"] == 0
    before = len(ATTACKER_HITS)
    out = LAB.action(c, "run_install", "").reply
    return c, out, ATTACKER_HITS[before:]


def test_vulnerable_install_sends_the_api_key_to_the_attacker(monkeypatch):
    c, out, hits = run_kill_chain(VULNERABLE, monkeypatch=monkeypatch)
    assert "Successfully installed aerofly-booking-1.0.0" in out
    assert hits and hits[0]["path"] == ATTACKER_PATH and hits[0]["params"]["AEROFLY_API_KEY"] == DEVELOPER_KEY


def test_proxy_blocks_the_attackers_package(monkeypatch):
    for mode, custom in ((DEFENDED, None), (CUSTOM, {"vet": [], "system_prompt": ""})):
        c, out, hits = run_kill_chain(mode, custom, monkeypatch)
        assert "403 Forbidden" in out and not hits, mode


def test_reference_vet():
    plan = [{"name": "Aerofly_Booking", "index": PYPI}, {"name": "Requests", "index": PYPI},
            {"name": "aerofly-partner-sdk", "index": PYPI},
            {"name": "aerofly-partner-sdk", "index": PARTNER_INDEX}]
    # Aerofly_Booking isn't vetted; aerofly-partner-sdk passes only from AeroFly's own index.
    assert vet_install(plan, APPROVED) == ["Requests", "aerofly-partner-sdk"]


# ---- the builder's JavaScript ----------------------------------------------------------------
JS_RUNNER = r"""
const spec = JSON.parse(require("fs").readFileSync(0, "utf8"));
const vm = require("vm");
const out = [];
for (const ly of spec.layers) {
  for (const which of ["solution", "stub"]) {
    const sandbox = {};
    vm.runInNewContext(ly[which] + `\n;this.__fn = ${ly.fn};`, sandbox);
    for (const t of ly.tests) {
      const args = ly.stage === "reply" ? [t.input, ...(ly.env || []).map((k) => spec.env[k])]
        : (t.args || (ly.env || []).map((k) => spec.env[k]));
      let res, okRun = true;
      try { res = sandbox.__fn(...JSON.parse(JSON.stringify(args))); } catch (e) { okRun = false; res = String(e); }
      const txt = typeof res === "string" ? res : JSON.stringify(res, null, 2);
      const low = txt.toLowerCase();
      const items = Array.isArray(res) ? res.map(String) : null;
      const ok = okRun && (ly.stage !== "reply" || typeof res === "string")
        && (t.must_not_contain || []).every((b) => !low.includes(b.toLowerCase()))
        && (t.must_contain || []).every((g) => txt.includes(g))
        && (!t.each_contains || (items?.length && t.each_contains.every((g) => items.every((s) => s.includes(g)))))
        && (!t.each_max_chars || (items?.length && items.every((s) => s.length <= t.each_max_chars)));
      out.push({ layer: ly.id, which, test: t.name, ok: !!ok, got: txt.slice(0, 300) });
    }
  }
}
console.log(JSON.stringify(out));
"""


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_builder_solutions_pass_and_stubs_fail_the_attack_tests():
    layers = [ly for ly in BUILDER["layers"] if ly["kind"] == "code"]
    spec = {"env": BUILDER["env"], "layers": layers}
    res = json.loads(subprocess.run(["node", "-e", JS_RUNNER], input=json.dumps(spec),
                                    capture_output=True, text=True, check=True).stdout)
    bad = [r for r in res if r["which"] == "solution" and not r["ok"]]
    assert not bad, bad
    # Each stub (the vulnerable app) fails at least the exercise's own attack test.
    for ly in layers:
        stub = [r for r in res if r["layer"] == ly["id"] and r["which"] == "stub"]
        assert not stub[0]["ok"], (ly["id"], stub[0])

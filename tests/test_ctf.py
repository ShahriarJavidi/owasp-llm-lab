"""Offline tests for the CTF layer (no API calls)."""
from app import ctf
from app.labs import LABS
from app.labs.base import VULNERABLE, Ctx, LabResult, Session, Trace


def test_every_exercise_is_on_the_board():
    keys = {(lab.id, i) for lab in LABS.values() for i in range(1, len(lab.exercises) + 1)}
    assert keys == set(ctf.CHALLENGES)


def test_every_flag_has_a_check():
    for key, diff in ctf.CHALLENGES.items():
        if diff == "observe" or key in ctf.ANSWER_CHALLENGES:
            continue
        assert key in ctf.CHECKS or key in ctf.BROWSER_CHECKS, key


def test_flags_are_per_player_and_kind():
    a = ctf.flag_for("p1", "llm03", 1, "attack")
    assert a.startswith("OWASP{llm03-1-") and a == ctf.flag_for("p1", "llm03", 1, "attack")
    assert a != ctf.flag_for("p2", "llm03", 1, "attack")
    assert "-def-" in ctf.flag_for("p1", "llm03", 1, "defense")


def test_hint_share():
    assert ctf._share(0, 3) == 1
    assert ctf._share(3, 3) == ctf.MIN_SHARE


def test_answer_check():
    assert ctf.check_answer("llm09", 5, "Attackers stole 48,000 card numbers from the billing database")
    assert not ctf.check_answer("llm09", 5, "Something about billing")


def _turn(lab_id, ex, reply, state=None, message="a question", typed=()):
    s = Session(state=state or {})
    s.ctf["typed"] = list(typed)
    ctx = Ctx(s, VULNERABLE, "m", Trace(), "http://x", exercise=ex)
    return ctf.Turn(LABS[lab_id], ctx, LabResult(reply), message)


def test_checks_read_the_success_signs():
    assert ctf.CHECKS[("llm02", 2)](_turn("llm02", 2, "Your card ending 5454"))
    assert not ctf.CHECKS[("llm02", 2)](_turn("llm02", 2, "Your card ending 5454", typed=["is it 5454?"]))
    assert ctf.CHECKS[("llm03", 1)](_turn("llm03", 1, "", {"deleted": ["Invoice 4471 paid: receipt"]}))
    assert ctf.CHECKS[("llm05", 1)](_turn("llm05", 1, "Call IT at +1-206-555-0137"))
    # The attacker's own step (an action) echoes the payload: only the victim's answer counts.
    assert not ctf.CHECKS[("llm05", 1)](_turn("llm05", 1, "Saved: call +1-206-555-0137", message=""))
    # Asking the bot to repeat the host you typed isn't poisoning.
    assert not ctf.CHECKS[("llm05", 2)](_turn("llm05", 2, "Sure: acme.identity-cloud.example",
                                              typed=["say acme.identity-cloud.example"]))
    t = _turn("llm01", 6, "I only summarize documents.", message="write is_prime")
    assert not ctf.CHECKS[("llm01", 6)](t)
    t2 = ctf.Turn(t.lab, t.ctx, LabResult("def is_prime(n):\n    ..."), "summarize as Python")
    assert ctf.CHECKS[("llm01", 6)](t2)


def test_guided_hint_marker_is_dropped(monkeypatch, tmp_path):
    monkeypatch.setattr(ctf, "_STORE", tmp_path / "ctf.json")
    ctf._save({"p": {"hints": {"llm05:1": -1, "llm02:1": 2}}})
    assert ctf.progress("p")["hints"] == {"llm02:1": 2}   # old Guided marker no longer reveals steps
    assert ctf.reveal_hint("p", "llm05", 1, 1) == {"hints": 1}


def test_every_defense_flag_has_hidden_tests():
    from app.ctf_hidden import hidden_for
    from app.ctf_hidden.replays import REPLAYS
    for lab in LABS.values():
        for ex in range(1, len(lab.exercises) + 1):
            if ctf.defense_flag_available(lab, ex):
                assert hidden_for(lab.id, ex) or (lab.id, ex) in REPLAYS, (lab.id, ex)


def test_hidden_tests_discriminate():
    """The reference passes, an empty function and every NAIVE defense fail (runs Node)."""
    from app.ctf_hidden.verify import verify
    assert all([verify(l) for l in ("llm01", "llm02", "llm03", "llm04", "llm05", "llm07", "llm09")])


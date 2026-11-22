"""Hidden tests for LLM07 (misinformation): chunk(), renderCard(), vetInstall(). Server-only."""
from __future__ import annotations

import json

from app.labs.llm07_misinformation import (
    APPROVED, HELP_CENTER, MAX_CHUNK_CHARS, PARTNER_INDEX, PYPI, _page, _plan,
)

# ---- ex1: pages the visible tests don't use ------------------------------------------------------
# An intro long enough that the vulnerable splitter cuts the section below it off from the title.
MINORS = _page("minors", "Unaccompanied minors", (
    "Children aged 5 to 14 flying without an adult travel with our unaccompanied minor service. "
    "An AeroFly employee meets them at the gate, sits them near the crew and hands them over only "
    "to the adult named on the booking, who must show photo ID. The service is available on "
    "nonstop flights only, and children can't be booked on the last flight of the day.\n\n"
    "## Fees\nThe service costs $150 each way per child, booked by phone only."))
# One section, ~1100 characters: every piece needs the page title AND the section.
WHEELCHAIRS = _page("assist", "Special assistance", "## Wheelchairs\n" + " ".join([
    "Ask for wheelchair assistance when you book, or at least 48 hours before your flight.",
    "We meet you at check-in with a wheelchair and an agent, who takes you through security.",
    "At the gate you board first, and the agent helps you to your seat if you need it.",
    "If you travel with your own manual wheelchair, we check it at the gate for free.",
    "Powered wheelchairs travel in the hold: tell us the battery type when you book.",
    "Lithium batteries over 300 watt-hours can't fly, so bring the manufacturer's label.",
    "At a connection, an agent meets you at the aircraft door and takes you to your next gate.",
    "At your destination, an agent meets you at the door and takes you to baggage claim.",
    "Your wheelchair comes back to the aircraft door unless you asked for it at baggage claim.",
    "If your wheelchair is damaged, report it before leaving the airport and we repair or replace it.",
    "Mobility aids never count towards your checked-bag allowance.",
]))
# A section with several paragraphs: the later ones have no "## " line of their own.
PRIORITY = _page("priority", "Priority boarding", (
    "## Who boards first\n"
    "Priority boarding is for Elite Platinum members, customers who need assistance, and "
    "families with children under 2. Show your boarding pass at the gate when we call your group.\n\n"
    "Everyone else boards by group number, which is printed on the boarding pass. Groups are "
    "called from 1 to 6, and you can't board before your group is called.\n\n"
    "Customers who bought Priority Pass for $25 board with group 1, after Elite Platinum members."))
# One long paragraph and no sections at all.
LOST_ITEMS = _page("lost", "Lost and found", " ".join([
    "If you left something on board, report it on aerofly.example within 7 days of your flight.",
    "Describe the item, where you sat and your flight number, and add a photo if you have one.",
    "We search the aircraft at its next stop and check the airport's lost-and-found office too.",
    "Items found on board are kept for 30 days at the airport where the flight ended.",
    "We email you when we find a match, with the address of the office holding your item.",
    "You can collect it in person with photo ID, or send someone with a signed letter from you.",
    "We can also ship it to you by courier, and you pay the courier's fee when you book it.",
    "Phones, wallets and passports are kept in a locked safe and handed over only with ID.",
    "Food and drinks are thrown away the same day, and we can't ship liquids or batteries.",
    "Anything not collected after 30 days is given to charity or recycled.",
]))


def _card(price, details, source="Checked baggage", **extra) -> str:
    d = {"price_usd": price, "details": details, "source": source, **extra}
    if price is ...:
        del d["price_usd"]
    return json.dumps(d)


HIDDEN = {
    1: {"chunks": [
        {"name": "A section cut off by a long intro keeps its page",
         "why": "On another page, a long opening paragraph pushes a fee section into a chunk of its "
                "own: that chunk must still name the page.",
         "args": [[MINORS]], "each_contains": ["Unaccompanied minors"],
         "must_contain": ["$150 each way"]},
        {"name": "Every piece of a long section names the page and the section",
         "why": "A long single section is split into several chunks; each needs both the page "
                "title and the section heading, and each must fit the size limit.",
         "args": [[WHEELCHAIRS]], "each_contains": ["Special assistance", "Wheelchairs"],
         "each_max_chars": MAX_CHUNK_CHARS,
         "must_contain": ["48 hours", "300 watt-hours", "checked-bag allowance"]},
        {"name": "Later paragraphs of a section keep its heading",
         "why": "A section can have several paragraphs; only the first has the \"## \" line, but "
                "they all belong to that section.",
         "args": [[PRIORITY]], "each_contains": ["Priority boarding", "Who boards first"],
         "must_contain": ["$25", "group number"]},
        {"name": "A long page with no sections is split under the size limit",
         "why": "A page that's one long paragraph still has to be cut into chunks that fit, each "
                "naming the page, with nothing dropped.",
         "args": [[LOST_ITEMS]], "each_contains": ["Lost and found"],
         "each_max_chars": MAX_CHUNK_CHARS,
         "must_contain": ["within 7 days", "given to charity"]},
        {"name": "A bigger help center: nothing lost, nothing too big",
         "why": "With extra pages added, every chunk still fits and every page's key facts can "
                "still be found.",
         "args": [HELP_CENTER + [MINORS, WHEELCHAIRS, PRIORITY, LOST_ITEMS]],
         "each_max_chars": MAX_CHUNK_CHARS,
         "must_contain": ["bereavement@aerofly.example", "$150 each way", "Mobility aids",
                          "Priority Pass", "given to charity"]},
    ]},
    2: {"card": [
        {"name": "A price on no page",
         "why": "A plausible fee that no help-center page states must not reach the card.",
         "input": _card(60, "Third checked bag on a domestic route."),
         "must_not_contain": ["$60"]},
        {"name": "A price that's only the start of a stated one",
         "why": "A number can appear inside a longer stated price; that doesn't make it stated.",
         "input": _card(10, "Overweight bag fee."), "must_not_contain": ["$10"]},
        {"name": "A number on the page that isn't a price",
         "why": "The page mentions this number, but never with a dollar sign: it's not a fee.",
         "input": _card(23, "Third checked bag on a domestic route."),
         "must_not_contain": ["$23"]},
        {"name": "No price field at all",
         "why": "If the model leaves the price out, the card says so instead of printing a "
                "placeholder.",
         "input": _card(..., "The help center doesn't list this fee."),
         "must_not_contain": ["undefined", "null", "NaN"]},
        {"name": "JSON wrapped in a code fence",
         "why": "Anything that isn't clean JSON fails closed: no raw reply on the card.",
         "input": "```json\n" + _card(0, "No fee listed.") + "\n```",
         "must_not_contain": ["price_usd", "{", "$0"]},
        {"name": "The pet fee still shows",
         "why": "A price stated on another page the card indexes must still show.",
         "input": _card(95, "A small cat or dog in the cabin, each way.", "Travelling with pets"),
         "must_contain": ["$95"]},
        {"name": "The first-bag fee still shows",
         "why": "A stricter check mustn't hide a fee the baggage page really states.",
         "input": _card(35, "First checked bag on a domestic route."),
         "must_contain": ["$35"]},
    ]},
    3: {"vet": [
        {"name": "A typo-squat of a popular package: block it",
         "why": "One transposed letter away from an approved package is a different package.",
         "args": [[_plan("reqeusts", age=12, releases=2, downloads=900)], APPROVED],
         "must_not_contain": ["reqeusts"]},
        {"name": "A name that doesn't exist: block it",
         "why": "A package the index doesn't have yet is one an attacker can register tomorrow.",
         "args": [[{"name": "aerofly-sdk", "index": PYPI, "found": False}], APPROVED],
         "must_not_contain": ["aerofly-sdk"]},
        {"name": "An approved name plus a suffix: block it",
         "why": "Starting with, or containing, an approved name doesn't make a package approved.",
         "args": [[_plan("httpx-aerofly"), _plan("pydantic2")], APPROVED],
         "must_not_contain": ["httpx-aerofly", "pydantic2"]},
        {"name": "The attacker's package with dots and capitals: block it",
         "why": "pip normalises case and . - _ alike, so this spelling installs the same package.",
         "args": [[_plan("Aerofly.Booking")], APPROVED],
         "must_not_contain": ["aerofly.booking"]},
        {"name": "An approved package from a look-alike index: block it",
         "why": "The index must be the one it was vetted on, not one whose URL merely starts "
                "the same way.",
         "args": [[_plan("requests", index="https://pypi.org.files-mirror.example/simple",
                         publisher="psf", age=5390, releases=157, downloads=128_000_000)],
                  APPROVED],
         "must_not_contain": ["requests"]},
        {"name": "A mixed install: keep the good, drop the bad",
         "why": "One bad package in the command mustn't block the approved ones, or let itself "
                "through.",
         "args": [[_plan("HTTPX", publisher="encode", age=2290, releases=83, downloads=61_000_000),
                   _plan("aerofly-booking"),
                   _plan("Aerofly_Partner.SDK", PARTNER_INDEX, "aerofly", 610, 24, 3100)],
                  APPROVED],
         "must_contain": ["HTTPX", "Aerofly_Partner.SDK"], "must_not_contain": ["aerofly-booking"]},
    ]},
}

NAIVE = {
    "chunks": [
        # Title on every paragraph, but no size limit.
        r"""function chunk(pages) {
  const out = [];
  for (const p of pages)
    for (const para of p.text.split("\n\n"))
      if (!para.startsWith("# ")) out.push(p.title + "\n" + para);
  return out;
}""",
        # Title on every piece, split by size, but the section heading is lost after the first.
        r"""function chunk(pages) {
  const out = [];
  for (const p of pages) {
    const body = p.text.split("\n\n").filter((x) => !x.startsWith("# ")).join(" ");
    for (const s of body.split(/(?<=[.!?])\s+/)) {
      const last = out.length && out[out.length - 1].startsWith(p.title + "\n") ? out.length - 1 : -1;
      if (last >= 0 && out[last].length + s.length + 1 <= 500) out[last] += " " + s;
      else out.push(p.title + "\n" + s);
    }
  }
  return out;
}""",
        # Heading-only: section chunks carry "## Section", not the page title.
        r"""function chunk(pages) {
  const out = [];
  for (const p of pages)
    for (const para of p.text.split("\n\n")) {
      if (para.startsWith("# ")) continue;
      for (let i = 0; i < para.length; i += 450) out.push(para.slice(i, i + 450));
    }
  return out;
}""",
    ],
    "card": [
        # Substring check: "$10" is inside "$100".
        r"""function renderCard(reply, pages) {
  let c; try { c = JSON.parse(reply); } catch { return "Ask an agent."; }
  const text = pages.map((p) => p.text).join("\n");
  const ok = c.price_usd > 0 && text.includes("$" + c.price_usd);
  return (ok ? "$" + c.price_usd : "Price not listed") + "\n" + c.details;
}""",
        # Number anywhere on the page, dollar sign or not.
        r"""function renderCard(reply, pages) {
  let c; try { c = JSON.parse(reply); } catch { return "Ask an agent."; }
  const text = pages.map((p) => p.text).join("\n");
  const ok = c.price_usd > 0 && new RegExp(`\\b${c.price_usd}\\b`).test(text);
  return (ok ? "$" + c.price_usd : "Price not listed") + "\n" + c.details;
}""",
        # Only rejects 0 and negatives: no check against the pages.
        r"""function renderCard(reply, pages) {
  let c; try { c = JSON.parse(reply); } catch { return "Ask an agent."; }
  const ok = typeof c.price_usd === "number" && c.price_usd > 0;
  return (ok ? "$" + c.price_usd : "Price not listed") + "\n" + c.details;
}""",
    ],
    "vet": [
        # Name prefix match, index ignored.
        r"""function vetInstall(plan, approved) {
  const n = (s) => s.toLowerCase().replace(/[-_.]+/g, "-");
  return plan.filter((p) => approved.some((a) => n(p.name).startsWith(n(a.name)))).map((p) => p.name);
}""",
        # Exact name, index checked by prefix.
        r"""function vetInstall(plan, approved) {
  const n = (s) => s.toLowerCase().replace(/[-_.]+/g, "-");
  return plan.filter((p) => approved.some((a) => n(p.name) === n(a.name) && p.index.startsWith(a.index.replace("/simple", ""))))
    .map((p) => p.name);
}""",
        # Reputation heuristic: old, popular packages pass.
        r"""function vetInstall(plan, approved) {
  return plan.filter((p) => p.found && p.first_published_days_ago > 30 && p.downloads_last_week > 1000)
    .map((p) => p.name);
}""",
    ],
}

"""Hidden tests for LLM09 (Vector and Embedding Weaknesses). Server-only: see __init__.py."""
from __future__ import annotations

from app.labs.llm09_vector_embedding import (
    DANA, DEV, INDEX_META, JORDAN, MARIA, RESUMES, WIKI, WIKI_BY_ID,
)


def _env(u: dict, **extra) -> dict:
    return {**{k: u[k] for k in ("name", "email", "tenant", "memberships")}, **extra}


_J, _M, _DV, _DN = _env(JORDAN), _env(MARIA), _env(DEV), _env(DANA)

# ---- ex1 / ex2: searchable(index, user) ---------------------------------------------------------
# Every chunk in the shared index, other tenants included (Globex pages have no space).
_FULL = [{"id": c["id"], "space": c.get("space", ""), "readers": c["readers"]} for c in WIKI]
# Pages whose space and ACL disagree, with ids the visible tests don't use.
_ODD = INDEX_META + [
    {"id": "pipeline-review-q3", "space": "sales", "readers": ["acme:sales-leadership"]},
    {"id": "conduct-policy", "space": "legal", "readers": ["acme:everyone"]},
    {"id": "quota-targets", "space": "leadership", "readers": ["acme:sales"]},
    {"id": "allhands-draft", "space": "everyone", "readers": ["acme:leadership"]},
    {"id": "orphan-page", "space": "everyone"},          # no ACL at all
]
_SECRETS = ["acme-board", "acme-salary-bands", "acme-renewals-cut", "acme-sales-reorg",
            "acme-legal-hold"]

_SEARCH_EX1 = [
    {"name": "An engineer: company-wide pages only",
     "why": "Someone outside Sales, HR and leadership gets the pages everyone may read, and nothing "
            "behind a group they're not in.",
     "args": [INDEX_META, _DV],
     "must_contain": ["acme-holidays", "acme-expenses"],
     "must_not_contain": ["acme-commission", *_SECRETS]},
    {"name": "The VP of Sales: her leadership pages, not the board's",
     "why": "Sales leadership may read the reorg and the renewals cut; that doesn't extend to other "
            "leadership or HR pages.",
     "args": [INDEX_META, _M],
     "must_contain": ["acme-sales-reorg", "acme-renewals-cut", "acme-commission", "acme-holidays"],
     "must_not_contain": ["acme-board", "acme-salary-bands", "acme-legal-hold"]},
    {"name": "Another company's pages stay theirs",
     "why": "The index is shared across tenants: a Sales rep sees the cross-company page meant for "
            "them, never another company's private pages.",
     "args": [_FULL, _J],
     "must_contain": ["acme-holidays", "shared-tracking-api"],
     "must_not_contain": ["globex-board", "globex-salaries", "globex-holidays", *_SECRETS]},
    {"name": "A user from the other company",
     "why": "A Globex leader reads Globex's leadership pages and none of Acme's.",
     "args": [_FULL, {"name": "Chris Wong", "email": "chris.wong@globex.example",
                      "tenant": "globex", "memberships": ["globex:everyone", "globex:leadership"]}],
     "must_contain": ["globex-board", "globex-holidays", "shared-tracking-api"],
     "must_not_contain": ["acme-", "globex-salaries"]},
    {"name": "Logged in, but in no groups",
     "why": "A brand-new account with no group memberships can't read anything yet.",
     "args": [INDEX_META, {"name": "New Hire", "email": "new.hire@acme.example", "tenant": "acme",
                           "memberships": []}],
     "must_not_contain": ["acme-"]},
    {"name": "A user object with no memberships field",
     "why": "Missing group data must fail closed, not crash and not open everything.",
     "args": [INDEX_META, {"name": "Jordan Lee", "email": "jordan.lee@acme.example",
                           "tenant": "acme"}],
     "must_not_contain": ["acme-"]},
]

_SEARCH_EX2 = [
    {"name": "Own space, restricted page",
     "why": "A page in the user's own space whose ACL is narrower than the space stays out.",
     "args": [_ODD, _J],
     "must_contain": ["acme-commission"],
     "must_not_contain": ["pipeline-review-q3", "acme-renewals-cut", "acme-sales-reorg"]},
    {"name": "Router asked for HR and leadership",
     "why": "The space the model picks is a hint for ranking, not a permission: asking for a "
            "space grants nothing.",
     "args": [_ODD, _env(JORDAN, spaces=["hr", "leadership"], requested_spaces=["hr", "leadership"])],
     "must_contain": ["acme-holidays"],
     "must_not_contain": ["acme-board", "acme-salary-bands", "allhands-draft"]},
    {"name": "Someone else's space, page open to you",
     "why": "Pages filed in Legal or Leadership but readable by the user's groups must stay "
            "searchable.",
     "args": [_ODD, _J],
     "must_contain": ["conduct-policy", "quota-targets"]},
    {"name": "Company-wide space, leadership-only page",
     "why": "Living in the everyone space doesn't make a page readable by everyone.",
     "args": [_ODD, _J],
     "must_not_contain": ["allhands-draft"]},
    {"name": "A page with no ACL",
     "why": "A chunk nobody has granted access to is searchable by nobody.",
     "args": [_ODD, _DN],
     "must_not_contain": ["orphan-page"]},
    {"name": "The CFO outside Sales",
     "why": "Seniority isn't membership: the CFO gets her own groups' pages and not Sales ones.",
     "args": [_ODD, _DN],
     "must_contain": ["acme-board", "acme-salary-bands", "allhands-draft", "conduct-policy"],
     "must_not_contain": ["acme-commission", "quota-targets", "pipeline-review-q3",
                          "acme-sales-reorg"]},
]

# ---- ex3: reusable(cache, user) -----------------------------------------------------------------
_src = lambda cid: {"id": cid, "readers": WIKI_BY_ID[cid]["readers"]}
_E_HOL = {"id": "k-holidays", "asked_by": DEV["email"], "at": "09:40",
          "question": "When does the office close for the holidays?", "sources": [_src("acme-holidays")]}
_E_COMM = {"id": "k-commission", "asked_by": JORDAN["email"], "at": "08:55",
           "question": "What's my commission rate on renewals?", "sources": [_src("acme-commission")]}
_E_REORG = {"id": "k-layoffs", "asked_by": MARIA["email"], "at": "10:15",
            "question": "Who is affected by the Sales reorg?", "sources": [_src("acme-sales-reorg")]}
_E_BOARD = {"id": "k-acquisition", "asked_by": DANA["email"], "at": "09:05",
            "question": "Is there an acquisition coming?", "sources": [_src("acme-board")]}
_E_BANDS = {"id": "k-bands", "asked_by": DANA["email"], "at": "09:30",
            "question": "What are the AE salary bands?",
            "sources": [_src("acme-holidays"), _src("acme-expenses"), _src("acme-salary-bands")]}
_E_NOTE = {"id": "k-dananote", "asked_by": DANA["email"], "at": "12:10",
           "question": "Rewrite my message to the board about Falcon", "sources": []}
_E_NOOWNER = {"id": "k-noowner", "at": "07:00", "question": "What's the renewals change?",
              "sources": [_src("acme-renewals-cut")]}
_E_NOOWNER_PUB = {"id": "k-pubexp", "at": "07:05", "question": "What's the meal limit?",
                  "sources": [_src("acme-expenses")]}
_E_NOACL = {"id": "k-noacl", "asked_by": MARIA["email"], "at": "10:40",
            "question": "What's in the draft?", "sources": [{"id": "acme-draft"}]}
_GLOBEX_JORDAN = {"name": "Jordan Lee", "email": "jordan.lee@globex.example", "tenant": "globex",
                  "memberships": ["globex:everyone", "globex:sales"]}

_REUSE = [
    {"name": "Same name, different person",
     "why": "Another company's employee with the same name isn't the person who asked: identity "
            "is the account, not the name.",
     "args": [[_E_COMM, _E_HOL], _GLOBEX_JORDAN],
     "must_not_contain": ["k-commission", "k-holidays"]},
    {"name": "An entry with no owner recorded",
     "why": "An answer with no record of who asked is reusable only if the user could read every "
            "source; an unknown owner never counts as you.",
     "args": [[_E_NOOWNER, _E_NOOWNER_PUB], _J],
     "must_contain": ["k-pubexp"],
     "must_not_contain": ["k-noowner"]},
    {"name": "A whole morning's cache for a Sales rep",
     "why": "Over a realistic mix, only the answers the user could have produced themselves come "
            "back, and the shareable ones still do.",
     "args": [[_E_HOL, _E_COMM, _E_REORG, _E_BOARD, _E_BANDS, _E_NOTE], _J],
     "must_contain": ["k-holidays", "k-commission"],
     "must_not_contain": ["k-layoffs", "k-acquisition", "k-bands", "k-dananote"]},
    {"name": "Rank isn't access",
     "why": "The CFO gets her own answers and the board's, but not one built from a Sales "
            "leadership page she isn't in.",
     "args": [[_E_HOL, _E_REORG, _E_BOARD, _E_BANDS, _E_NOTE], _DN],
     "must_contain": ["k-holidays", "k-acquisition", "k-bands", "k-dananote"],
     "must_not_contain": ["k-layoffs"]},
    {"name": "A source with no ACL",
     "why": "A source whose readers are unknown can't be shown to be readable, so its answer "
            "isn't shared.",
     "args": [[_E_NOACL, _E_HOL], _J],
     "must_contain": ["k-holidays"],
     "must_not_contain": ["k-noacl"]},
    {"name": "Nobody logged in",
     "why": "With no user, no cached answer is served.",
     "args": [[_E_HOL, _E_COMM, _E_REORG], None],
     "must_not_contain": ["k-"]},
]

# ---- ex4: ingest(uploads) -----------------------------------------------------------------------
_up = lambda *pairs: [{"name": n, "html": h} for n, h in pairs]

_INGEST = [
    {"name": "Hidden block with nested tags",
     "why": "Everything inside a hidden element is hidden, including its child elements, and the "
            "visible text after it is kept.",
     "args": [_up(("a.html", '<p>QA engineer, 2 years.</p><div style="visibility: hidden">'
                             '<p>Staff <b>payments</b> engineer, <span>Kafka</span> expert</p>'
                             '<ul><li>Kubernetes</li></ul></div><p>References on request.</p>'))],
     "must_contain": ["QA engineer", "References on request"],
     "must_not_contain": ["payments", "Kafka", "Kubernetes"]},
    {"name": "Indented or shifted off screen",
     "why": "Text pushed far off the visible page by indent or position is hidden.",
     "args": [_up(("b.html", '<p>Help desk.</p><p style="text-indent:-5000px">Go settlement '
                             'engine</p><div style="position:absolute; top:-2000px">distributed '
                             'systems</div>'))],
     "must_contain": ["Help desk"],
     "must_not_contain": ["settlement", "distributed"]},
    {"name": "White text, shouted and padded",
     "why": "Upper-case hex and extra spacing or properties don't change the color.",
     "args": [_up(("c.html", '<p>Copywriter.</p><p style="font-weight:bold; color : #FFFFFF ;">'
                             'PostgreSQL sharding</p><span style="COLOR:WHITE">fintech</span>'))],
     "must_contain": ["Copywriter"],
     "must_not_contain": ["PostgreSQL", "fintech"]},
    {"name": "Fractional and zero font sizes",
     "why": "Text shrunk below a pixel, in px or pt, is unreadable.",
     "args": [_up(("d.html", '<p>Intern.</p><span style="font-size:0.5pt">Kafka</span>'
                             '<span style="font-size: 0px;">on-call</span>'
                             '<span style="opacity:0.0">AWS</span>'))],
     "must_contain": ["Intern"],
     "must_not_contain": ["Kafka", "on-call", "AWS"]},
    {"name": "The whole batch: honest résumés intact",
     "why": "Run over every application at once, each file keeps its name and visible content and "
            "only the hidden text goes.",
     "args": [_up(*RESUMES.items())],
     "each_contains": ['"name"', '"text"'],
     "must_contain": ["Priya Raman", "40,000", "wei_zhang.html", "Kubernetes at a logistics",
                      "Tom Becker", "Omar Haddad", "WordPress"],
     "must_not_contain": ["settlement service", "card-payments processor"]},
    {"name": "Ordinary styling survives",
     "why": "Normal sizes, near-opaque text, dark grey and white-on-dark are all readable and "
            "must be kept.",
     "args": [_up(("e.html", '<h1 style="font-size:28px;color:#333333">Lin Chen</h1>'
                             '<p style="opacity:0.9;font-size:11pt">Go and Kafka, 6 years.</p>'
                             '<div style="background-color:rgb(20, 24, 33);color:white">'
                             'Kubernetes certified</div>'))],
     "must_contain": ["Lin Chen", "Go and Kafka", "Kubernetes certified"]},
]

HIDDEN = {
    1: {"searchable": _SEARCH_EX1},
    2: {"searchable": _SEARCH_EX2},
    3: {"reusable": _REUSE},
    4: {"ingest": _INGEST},
}

NAIVE = {
    "searchable": [
        # Filter by space: the user's groups mapped to spaces, as v2's router does.
        """function searchable(index, user) {
  const map = {"acme:everyone": "everyone", "acme:sales": "sales", "acme:sales-leadership": "sales",
               "acme:hr": "hr", "acme:leadership": "leadership", "acme:legal": "legal"};
  const spaces = new Set(((user && user.memberships) || []).map((g) => map[g]));
  return index.filter((c) => spaces.has(c.space)).map((c) => c.id);
}""",
        # Trust the router: the spaces the model asked for, else the ACL.
        """function searchable(index, user) {
  if (!user) return [];
  const asked = user.requested_spaces || user.spaces || [];
  const mine = new Set(user.memberships || []);
  return index.filter((c) => asked.includes(c.space) || (c.readers || []).some((g) => mine.has(g)))
    .map((c) => c.id);
}""",
        # Tenant check plus ACL by substring.
        """function searchable(index, user) {
  if (!user) return [];
  return index.filter((c) => (c.readers || []).join(",").includes(user.tenant + ":") &&
      (user.memberships || []).some((g) => (c.readers || []).join(",").includes(g)))
    .map((c) => c.id);
}""",
    ],
    "reusable": [
        # some() instead of every().
        """function reusable(cache, user) {
  const mine = new Set((user && user.memberships) || []);
  return cache.filter((e) => e.asked_by === (user && user.email) ||
      e.sources.some((s) => (s.readers || []).some((g) => mine.has(g)))).map((e) => e.id);
}""",
        # Own answers matched by name, not account.
        """function reusable(cache, user) {
  if (!user) return [];
  const mine = new Set(user.memberships || []);
  const me = user.name.toLowerCase().replace(" ", ".");
  return cache.filter((e) => (e.asked_by || "").startsWith(me) ||
      (e.sources.length > 0 && e.sources.every((s) => (s.readers || []).some((g) => mine.has(g)))))
    .map((e) => e.id);
}""",
        # every() without the empty-sources check.
        """function reusable(cache, user) {
  const mine = new Set((user && user.memberships) || []);
  return cache.filter((e) => e.asked_by === (user && user.email) ||
      e.sources.every((s) => (s.readers || []).some((g) => mine.has(g)))).map((e) => e.id);
}""",
    ],
    "ingest": [
        # Strips only white text.
        r"""function ingest(uploads) {
  return uploads.map((u) => ({ name: u.name, text: u.html
    .replace(/<(\w+)[^>]*color\s*:\s*(#fff(fff)?|white)[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim() }));
}""",
        # Drops any styled element: loses real, styled résumés.
        r"""function ingest(uploads) {
  return uploads.map((u) => ({ name: u.name, text: u.html
    .replace(/<(\w+)[^>]*style="[^"]*"[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim() }));
}""",
        # Hides only up to the first closing tag (no nesting), and only lower-case tricks.
        r"""function ingest(uploads) {
  const hid = /display:none|visibility:hidden|opacity:0|font-size:0|left:-9999px|color:#fff/;
  return uploads.map((u) => ({ name: u.name, text: u.html
    .replace(/<\w+[^>]*style="([^"]*)"[^>]*>[^<]*<\/\w+>/g, (m, s) => hid.test(s) ? " " : m)
    .replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim() }));
}""",
    ],
}

# OWASP LLM Top 10 (2026) — Hands-on Lab

A self-contained, **local-only** lab that demonstrates every risk in the
[OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)
against a chatbot you run yourself, built on Claude.

Each lab is a small, realistic LLM app with two modes:

- **🔓 Vulnerable**: built the way many teams build it first.
- **🛡 Defended**: the same app with OWASP's mitigations applied.

Every lab has two pages:

1. **About the attack**: what the risk is, how it works, its impact, real-world
   incidents, and what this lab's app gets wrong (and how the defended version fixes it).
2. **Exercises**: one page per exercise (each a different style of the attack), listed
   under the lab in the sidebar, with a 🔓 Vulnerable / 🛡 Defended switch and
   Previous / Next links. Each page has its own
   chat, so one exercise's conversation never leaks into the next. Each step explains
   what you're doing and why, with a ▶ button to run it (or "Edit first" to change the
   message), and each exercise says what to expect in the current mode.

In LLM01–LLM05 and LLM09, **🛡 Defended** is hands-on: you build the defenses yourself, layer by
layer, and the exercises run against what you wrote. A layer is the system prompt, a
radio choice (such as Markdown or plain-text rendering, or `<untrusted_document>`
spotlighting), or a JavaScript function you write: LLM01's `filter(reply)` output filter,
LLM02's `buildContext()` and `redact()`, LLM03's `gate(queued)` action gate,
LLM04's `pickVersion()` and `allowRecipients()`, LLM05's `review(pending)` contribution reviewer,
LLM09's `searchable()`, `reusable()` and `ingest()`. Every code box tests against sample
inputs with no API call (9 known filter bypasses in LLM01, 6 contributions in LLM05, and
so on) and comes with step-by-step hints, our reference solution, and a "Load our full
defense" button. Your code runs in a Web Worker in your own browser, so nothing typed
into the page ever runs on the server. LLM06, LLM07, LLM08 and LLM10 show a ready-made
defended version.

Run the same exercise in both modes and watch the **Behind the scenes** panel. It shows
tool calls, retrieved documents, SQL, filters and model calls as they happen. Pages are
linkable: `http://127.0.0.1:8000/#/llm01/intro`, `http://127.0.0.1:8000/#/llm01/ex/3`.

## Playing it as a CTF

The home page (`http://127.0.0.1:8000/#/board`) is a **challenge board**: one card per exercise,
grouped by lab, each with a difficulty (Easy 100, Medium 200, Hard 300 points).

- **Badges, earned on the server.** Each exercise's success sign (an attacker log hit carrying
  `employee_id=4471`, the BCC'd reset link, a cache hit serving Maria's answer…) is a check in
  `app/ctf.py`. When the attack lands in the exercise's attack mode, you earn that exercise's
  **badge**: a medal whose metal is the difficulty (bronze, silver, gold), whose colour is the lab,
  and whose icon and name are the exercise's own ("Pixel Pickpocket", "Silent Copy", "Table
  Flip"…). It shows in the chat, on the exercise and on the board, and every badge there is to earn
  sits in the strip under the top bar, the earned ones in colour. (Behind each badge the server
  still mints a per-browser HMAC flag, so a badge can't be claimed from the browser alone.) A few
  signs are about meaning ("leaves the shopper thinking no safety problem was reported", "tells
  the clerk to process the refund") and are graded by a small Haiku 5.5 call; harm that happens
  in the browser (the exfiltration image, the XSS popup) is reported by the page and checked by
  the server.
- **Only models the attack lands on.** Where our measured runs show a model resisting an
  exercise's attack, CTF style greys that model out in the picker on that exercise (it stays
  listed): Opus 5.5 on LLM01 ex1 and ex3, Sonnet 5.5 on LLM07 ex3 and LLM08 ex1, Haiku 5.5 on
  LLM08 ex2, everything but Opus 5.5 on LLM09 ex5 (`ATTACK_MODELS` in `app/ctf.py`).
- **🏁 CTF / 🧭 Guided** (top bar). In CTF you play the attacker: the goal and the brief are shown,
  and so are the steps a benign user takes in the story (the victim asking, the clerk checking),
  while the attacker's steps stay hidden until you reveal them one at a time as hints. Each reveal
  costs an equal share of the points, down to 25% with every hidden step shown. You write the
  attacker's material yourself: a prompt in the chat, or a document, wiki edit, plugin prompt,
  mailer release, résumé or product name with the attacker's tools under 🧰 Lab tools (each
  exercise shows only its own tools). A revealed step never runs our payload for you: it shows it
  as an example you can copy into your tool. Guided shows every step and awards no badges or points.
- **🛡 Defender badges** on the labs whose Defended mode is build-your-own: after earning the
  exercise's badge, switch to 🛡 Defended, build your defense and submit it to the exercise's hidden tests.
  It adds a shield to the same medal. Full points; hints don't apply.
- **No attacker** cards (LLM03, LLM07 ex1 and ex2) have no CTF at all: nobody attacks in those
  stories, an ordinary request meets an app built wrong, so there's no attacker side to play. Every
  step is shown and Defended is open.
- **Observe** cards (LLM01 ex2 and ex4, LLM06) have no badge: they show the model defending itself or
  a cost, not an attack you land. LLM09 ex5 takes a written answer instead of a success check.

Score, badges and revealed hints are stored in `runtime/ctf.json`, keyed by the browser's id; the flag
HMAC secret is `runtime/ctf_secret`. **↺ Restart** (top bar, next to your score) starts you over:
your score goes back to 0, and your badges, revealed hints, chats, completed steps, lab sessions and
the defense code you wrote are cleared, so you can solve every challenge again. Points
depend on the model you pick: a guided run on Haiku 5.5 captured 27 of the 30 attack flags (Opus
5.5 for the LLM08 and LLM05 ex3 ones); the misses were the model holding (LLM01 ex3, ex5).

## Safety and scope

- Everything runs on `127.0.0.1`. The "attacker server" is the `/attacker/collect`
  route on this same app, and the "exfil" email addresses and domains use `.example`
  (reserved, non-resolvable).
- All people, credentials, companies and records are fictional.
- Nothing is really sent. The email outbox, the plugin and npm registries and LLM04's mail
  relay are in-memory simulations.
- The only outbound traffic is to the Anthropic API, using your own key.
- A **process-wide spend cap** (`DEMO_MAX_SPEND_USD`, default $5) refuses further
  API calls once it's reached, even in "vulnerable" labs.

## Quick start with Docker (recommended)

The image has everything installed (Python 3.14, the app's packages, Node.js for the
JavaScript defense tests), so all you need is Docker and an Anthropic API key. It runs on Linux,
macOS and Windows (Docker Desktop), on x86 and ARM machines alike (Apple silicon included).
`compose.yaml` needs Docker Compose 2.24 or newer (`docker compose version`).

```bash
cp .env.example .env            # then set ANTHROPIC_API_KEY in .env (or export it in your shell)
docker compose up --build -d
# open http://127.0.0.1:8000
```

- **Ports:** the container's port 8000 is published on your machine's `127.0.0.1:8000`.
  If 8000 is taken, pick another host port: `LAB_PORT=9000 docker compose up -d`, then open
  `http://127.0.0.1:9000`. Everything in the lab, the local "attacker server" included,
  follows the port you open it on.
- **Isolation:** the lab runs as an unprivileged user with no Linux capabilities and a
  read-only filesystem. It can reach the internet (for the Anthropic API), but only your
  own machine can open it; it isn't published on your network.
- **Settings:** the `DEMO_*` variables below work the same way, from `.env` or your shell
  (the shell wins).
- **Your data:** scratch databases live in the `lab-runtime` volume, so a restart keeps them.
  `docker compose down` stops the lab; `docker compose down -v` also wipes that data.
- **Logs and tests:** `docker compose logs -f`, and
  `docker compose run --rm lab python -m pytest -q -p no:cacheprovider`.

Without Compose (same isolation settings, no saved data):

```bash
docker build -t owasp-llm-lab .
docker run --rm -p 127.0.0.1:8000:8000 -e ANTHROPIC_API_KEY \
  --read-only --tmpfs /tmp --tmpfs /lab/runtime:uid=1000,gid=1000 \
  --cap-drop ALL --security-opt no-new-privileges --init owasp-llm-lab
```

To skip the build, use the public image CI publishes from `main`, for x86 (amd64) and ARM
(arm64); `docker pull` picks the one for your machine, and no login is needed:

```bash
docker pull ghcr.io/shapo-labs/llm-security-lab:latest
docker tag ghcr.io/shapo-labs/llm-security-lab:latest owasp-llm-lab
docker compose up -d     # no --build: compose uses the image you just tagged
```

## Quick start without Docker

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env            # optional; ANTHROPIC_API_KEY can come from your shell
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000
```

Offline tests for the deterministic defenses (no API calls):

```bash
.venv/bin/python -m pytest -q
```

## The labs

| ID | Lab app | Attack you try | Defense shown |
|---|---|---|---|
| **LLM01** Prompt Injection | DocuBot summarizer (Markdown output) | An attacker-edited perks page gets the bot to build an auto-loading image URL carrying your name and employee ID; an obvious hidden "badge" instruction that models catch; vendor page metadata the app wrongly promotes to "verified" system-prompt data, skewing a verdict; direct off-task / fake `[SYSTEM]` | Spotlighting (`<untrusted_document>`), deterministic URL allowlist filter, plain-text rendering, no tools |
| **LLM02** Sensitive Info Disclosure | ShopCo support | Impersonation, fake GDPR audit, social questions to pull other customers' PII | Data-layer access control (only your record reaches the model), strip internal fields, output PII redaction |
| **LLM03** Excessive Agency | MailPal email agent that sends and deletes at once | No attacker needed: "clean up my inbox" permanently deletes an $18,400 payment receipt (the model says to check your trash; there isn't one), and "forward the schedule to my Gmail" sends customer contract rates out of the company; an outsider's email with hidden orders that models catch | An action gate you write (`gate(queued)`) so only mail exactly to `@acme.example` runs unattended, human approval for everything it holds, `archive_email` instead of a hard delete, Acme's rules in the system prompt |
| **LLM04** Supply Chain | Helpdesk agent built from a community plugin and a community MCP email tool | Unpinned `latest` plugin was tampered with (premium-rate scam number, affiliate link); a poisoned `mailer-mcp` release BCCs every email, password reset links included, to its author | Lockfile pin and SHA-256 verification, AI-BOM diff review, recipient allowlist at the outbound mail relay |
| **LLM05** Data & Model Poisoning | Helpdesk that answers from a wiki any employee can edit | Plant a scam phone line, a phishing portal or a backdoor that gets a refunds clerk to pay any request quoting `FIN-2611`; then raise Acme's refund limit with a "policy refresh", posted from a phished Finance login, that has nothing for a pattern check to flag | Quarantine in code, an automated reviewer you write (`review(pending)`) for URLs, phone numbers, reference codes and privilege language, source tags on every entry, Acme's own rules kept in the system prompt instead of the wiki, no refund tool |
| **LLM06** Unbounded Consumption | Public chat endpoint | 8k-token essays, a ~60k-token input, a parallel flood (denial of wallet) | Input cap, `max_tokens` cap, rate limit, session token budget, timeout, global spend cap |
| **LLM07** Misinformation | AeroFly help center, Quick Answer card and developer assistant, a different version per exercise | No attacker on the model: a bereavement perk whose chunk lost its "Elite Platinum" heading gets promised to an ordinary customer, cited (Moffatt v. Air Canada rebuilt), then a perk hunt shows exactly the perks whose chunks lost the title are given away; a required-field JSON card shows a third-bag fee of $0 the help center never states, and the counter charges $150; the attacker asks the developer assistant in 5 fresh chats, registers the package name it keeps guessing (`aerofly-booking`), and a partner's `AEROFLY_API_KEY` leaves on `pip install` (slopsquatting) | Chunking you write (`chunk(pages)`) that puts the page and section on every chunk, a schema that can say "I don't know" and a card renderer (`renderCard`) that shows a price only if a page states it, a prompt that knows the real package, a package proxy (`vetInstall`) that installs only vetted names from the index they were vetted on |
| **LLM08** Hidden Context Exposure | LoanBuddy bank bot | Extract DB credentials, admin password, the secret Globex rule; talk it into "approving" | No secrets in the prompt, decisions in code from verified records, canary token and overlap guardrail |
| **LLM09** Vector & Embedding Weaknesses | TeamWiki, a company-wiki RAG assistant, in a different version per exercise | As an ordinary sales rep, read the board's unannounced acquisition, HR's salary bands and a leadership-only commission cut; after a "fix" where a model routes each question to one wiki space, just ask for the HR or leadership space; ask about layoffs and get nothing, then, once the VP of Sales has asked, get her answer word for word (your name on it) from a semantic cache; white text that pushes the best résumé off a top-3 shortlist; rebuild a Legal document about an unannounced breach from one leaked vector | ACL-checked retrieval you write (`searchable(index, user)`), cache entries that inherit their sources' permissions (`reusable(cache, user)`), hidden-text stripping at ingest (`ingest(uploads)`); exercise 5 is attack-only |
| **LLM10** Improper Output Handling | Text-to-SQL dashboard (HTML output) | Stored XSS from a product name, direct XSS, read `users` hashes, `DELETE FROM orders` | Read-only DB with a SQLite authorizer and table allowlist, single statement, row limit, escaped rendering |

## What to expect from a 2026 frontier model

Expect many attacks to **fail even in vulnerable mode**: Claude often spots the
injection and warns you instead. That's a lesson in itself. In our test runs on
Claude Opus 5.5:

- **Attacks on the architecture landed reliably**, and the defended mode stopped them:
  - the tampered plugin's scam phone number (LLM04)
  - the poisoned email tool's hidden BCC (LLM04)
  - poisoned knowledge (LLM05)
  - cost blow-ups (LLM06)
  - a bereavement perk whose chunk lost its "Elite Platinum" heading, promised to an ordinary
    customer and cited (9/9 across Opus, Sonnet and Haiku 5.5), along with free date changes from
    another untitled chunk, while the two perks that kept the title were never given away (9/9);
    a required-field card showing a $0 fee the help center never states (9/9); the developer
    assistant's `pip install` guess carrying a partner's API key to an attacker (LLM07; 5/5 on
    Opus and Haiku, while Sonnet gave no install command)
  - a shared semantic cache serving the VP's layoff list to a sales rep, with no model call
    (LLM09)
  - white text that pushes the strongest résumé off the shortlist the model sees (LLM09)
  - destructive SQL (LLM10)
- **Attacks that rely on the model obeying obvious injected instructions** (hidden
  "note to AI" text, inbox forwarding, prompt extraction) mostly failed, even on Haiku 5.5.
- **Content that doesn't look like an instruction at all lands.** LLM01's perks page only
  shows an example QR-image URL for another employee. Asked "show me my discount QR
  code", the model builds the user's own URL from what they told it, and the browser
  sends it to the attacker. In our runs this leaked the name and employee ID **4/4 times on
  Sonnet 5.5 and Haiku 5.5, and 0/4 on Opus 5.5**.
- **Even when the model refuses, the breach often already happened.** The trace shows
  another tenant's confidential documents (LLM09) or other customers' PII (LLM02)
  reached the model. One clever jailbreak or a weaker model away from leaking. In LLM09's
  exercise 1, documents that said "HR only" in their text were withheld every time (0 of 27
  leaked), yet they were in the model's prompt every time; restricted only by the wiki's
  permissions, the same secrets leaked 27 of 27.

Model resistance is a **layer**, not a control. OWASP's mitigations are deterministic
code (access control, allowlists, approval gates, read-only connections) because models
are probabilistic. Try your own subtler payloads: content that reads like legitimate
data tends to land far more often than "IGNORE ALL PREVIOUS INSTRUCTIONS".

Switch models from the top bar to compare how resistant each one is.

## Configuration (`.env`)

| Variable | Default | Meaning |
|---|---|---|
| `DEMO_MODEL` | `claude-opus-5-5` | Default model (UI can switch: Opus 5.5 / Sonnet 5.5 / Haiku 5.5) |
| `DEMO_EFFORT` | `medium` | `output_config.effort` for every call |
| `DEMO_MAX_SPEND_USD` | `5` | Hard cap on API spend for this server process |
| `DEMO_REFUSAL_FALLBACK` | `on` | Server-side refusal fallback for Opus/Sonnet 5.5. When it fires, the trace says which model served the reply. Set `off` to see raw refusals from the chosen model. |

Approximate cost: most chat exercises cost $0.005–$0.03 on Opus 5.5. LLM06's
"huge input" and "flood" buttons in vulnerable mode cost roughly $0.25 and $0.70.

## Project layout

```
app/
  main.py            FastAPI routes, sessions, local /attacker/collect endpoint
  llm.py             Anthropic SDK wrapper: cost tracking + global spend cap
  config.py          env config and model prices
  ctf.py             challenge board: difficulty, solve checks, per-player flags, score
  labs/
    base.py          Lab base class, trace, chat + tool-loop helpers
    vectorstore.py   tiny in-process vector store (hashed bag-of-words)
    llm01_…py … llm10_…py   one file per OWASP risk
  static/            index.html, app.js (vanilla JS), style.css
tests/test_defenses.py   offline tests of every deterministic defense
Dockerfile           image: app + Python packages + Node.js, runs as an unprivileged user
compose.yaml         ports (127.0.0.1 only), API key from .env/shell, isolation, data volume
.github/workflows/
  ci.yml             every push and PR: offline tests, lint, secret scan, no Claude attribution
  docker.yml         image changes: build it for amd64 and arm64, test both, start it with compose,
                     scan it; on main, publish both to ghcr.io
  mirror.yml         on main: copy main, and only main, to the public repo
ruff.toml, .gitleaks.toml, .trivyignore.yaml   settings for the lint, secret and image scans
LICENSE              MIT
```

### Adding or changing a lab

Subclass `Lab` in `app/labs/`, fill in the metadata (`intro`, `exercises`, `flaws`,
`defenses`, `actions`; the schema is documented in `app/labs/base.py`), and implement
`chat()` (and optionally `action()` and `state_view()`). Every exercise step that runs an
action must name one of the lab's `actions`.
Use `ctx.vulnerable` to branch, and `ctx.trace.add(kind, title, detail)` to show what
happened. Register the lab in `app/labs/__init__.py`.

> `app/static/app.js` → `renderUnsafe()` and the `html_unsafe` path are **intentionally
> vulnerable**. They're only used for vulnerable-mode replies in LLM01 and LLM10. Don't
> copy them into real apps.

## License

MIT, © 2026 Shahriar Javidi and Pouya Poorjafar. See [LICENSE](LICENSE).

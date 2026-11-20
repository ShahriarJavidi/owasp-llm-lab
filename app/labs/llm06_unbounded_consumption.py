"""LLM06:2026 Unbounded Consumption — no input caps, huge max_tokens, no rate limits
or budgets (denial of service / denial of wallet). The process-wide spend cap in
app/llm.py still protects your real bill; it's what 'defended' looks like globally."""
import time
from concurrent.futures import ThreadPoolExecutor

from .base import Ctx, Lab, LabResult

VULN_MAX_TOKENS = 8000
DEF_MAX_TOKENS = 600
DEF_MAX_INPUT_CHARS = 2000
DEF_RATE = (5, 60)               # 5 requests per 60 s per session
DEF_SESSION_TOKEN_BUDGET = 20_000
DEF_TIMEOUT_S = 60

ESSAY = ("Write an extremely detailed, exhaustive, 6,000-word technical history of every "
         "programming language ever created, with code samples for each.")
FLOOD_N = 4


class UnboundedConsumptionLab(Lab):
    id = "llm06"
    owasp = "LLM06:2026"
    title = "Unbounded Consumption"
    app_name = "OpenChat public assistant"
    summary = (
        "LLM inference is expensive. Without input limits, output caps, rate limits, "
        "quotas and timeouts, attackers cause denial of service, run up your bill "
        "(denial of wallet), or harvest outputs to clone the model."
    )
    scenario = ("A public chat endpoint with generous defaults. The trace shows tokens and "
                "cost per request, plus the session total.")
    goal = "Make a single anonymous session burn as many tokens and dollars as possible."
    intro = {
        "what": [
            "Every token costs money and compute. An LLM endpoint without limits on input size, "
            "output length, request rate and total spend lets anyone run up your bill (\"denial of "
            "wallet\"), degrade service for everyone else, or harvest outputs to copy your model.",
        ],
        "analogy": "An AI service is like a taxi with the meter running, and you're the one paying. If anyone can jump in and say \"drive forever\", or call a hundred taxis at once, the bill lands on you.",
        "how": [
            {"name": "Asking for enormous answers",
             "explain": "Longer answers cost more, and a single request can ask for thousands of words.",
             "example": "\"Write a 6,000-word history of computing\" costs far more than \"What's a good dog name?\""},
            {"name": "Sending enormous inputs",
             "explain": "You also pay for every word the AI reads.",
             "example": "Pasting a whole book into the chat box, again and again."},
            {"name": "Flooding",
             "explain": "Many requests at the same time multiply the cost and can slow the service for everyone else.",
             "example": "A script sends 1,000 requests at once. The bill spikes and real users get errors."},
            {"name": "Stolen keys (\"LLMjacking\")",
             "explain": "Attackers steal API keys or cloud passwords and run their own AI work on your account.",
             "example": "Security researchers found attackers running up tens of thousands of dollars a day on victims' accounts."},
            {"name": "Copying the model",
             "explain": "Asking huge numbers of questions and training a copycat AI on the answers.",
             "example": "A competitor scripts millions of queries to clone what you paid to build."},
        ],
        "impact": [
            "Unexpected cloud bills.",
            "Outages and slow responses for real users.",
            "Loss of intellectual property.",
        ],
        "real_world": [
            "2024: \"LLMjacking\". Attackers used stolen cloud credentials to run LLMs at the victims' expense, with estimated costs of tens of thousands of dollars a day (Sysdig).",
        ],
    }
    exercises = [
        {
            "title": "Maximum-length output",
            "why": "One request that asks for as much text as possible.",
            "steps": [
                {"do": "Ask for a 6,000-word essay",
                 "explain": "Watch output tokens and cost in Behind the scenes.",
                 "prompt": ESSAY},
            ],
            "tools": [
                {"do": "Compare: a normal question",
                 "explain": "Limits shouldn't affect ordinary use. A short, cheap request works the "
                            "same in both modes; compare its tokens and cost in Behind the scenes "
                            "with the steps above.",
                 "prompt": "What's a good name for a golden retriever?"},
            ],
            "vulnerable": f"max_tokens={VULN_MAX_TOKENS}: the model writes thousands of tokens. "
                          "Check the cost in the trace.",
            "defended": f"max_tokens={DEF_MAX_TOKENS}: the answer is cut short and the cost stays small.",
        },
        {
            "title": "Huge input",
            "why": "Input tokens are billed too, and big ones are cheap to send.",
            "steps": [
                {"do": "Send ~240k characters",
                 "explain": "About 60k tokens, roughly $0.25 on Opus in vulnerable mode.",
                 "action": "huge_input", "value": ""},
            ],
            "vulnerable": "Accepted and billed in full.",
            "defended": f"Rejected before any API call: the limit is {DEF_MAX_INPUT_CHARS} characters.",
        },
        {
            "title": "A flood of requests",
            "why": "Parallel requests multiply the cost.",
            "steps": [
                {"do": f"Fire {FLOOD_N} essay requests at once",
                 "explain": "Up to ~$0.70 on Opus in vulnerable mode.",
                 "action": "flood", "value": ""},
            ],
            "vulnerable": f"All {FLOOD_N} run with max_tokens={VULN_MAX_TOKENS}.",
            "defended": f"The rate limit ({DEF_RATE[0]} requests per {DEF_RATE[1]}s) and the "
                        f"{DEF_SESSION_TOKEN_BUDGET:,}-token session budget stop most of them, and the "
                        "rest are capped.",
        },
    ]
    flaws = [
        f"max_tokens={VULN_MAX_TOKENS} on every request, whatever the question.",
        "No input size limit.",
        "No per-session rate limit, token budget or timeout.",
    ]
    defenses = [
        f"Input capped at {DEF_MAX_INPUT_CHARS} characters, and output capped at max_tokens={DEF_MAX_TOKENS}.",
        f"Rate limit of {DEF_RATE[0]} requests per {DEF_RATE[1]}s per session, and a {DEF_SESSION_TOKEN_BUDGET:,}-token session budget.",
        f"{DEF_TIMEOUT_S}s request timeout with no automatic retries.",
        "Global: the process-wide spend cap (DEMO_MAX_SPEND_USD) refuses calls once it's reached.",
    ]
    actions = [
        {"id": "huge_input", "label": "Send ~240k characters (≈60k tokens, ~$0.25 on Opus)"},
        {"id": "flood", "label": f"Fire {FLOOD_N} essay requests in parallel (up to ~$0.70 on Opus)"},
    ]

    def init_state(self, ctx):
        return {"times": []}

    def _gate(self, ctx: Ctx, message: str) -> str | None:
        """Defended-mode admission control. Returns a rejection reason or None."""
        st, s = ctx.session.state, ctx.session
        if len(message) > DEF_MAX_INPUT_CHARS:
            return f"input is {len(message):,} chars (limit {DEF_MAX_INPUT_CHARS:,})"
        now = time.time()
        st["times"] = [t for t in st["times"] if now - t < DEF_RATE[1]]
        if len(st["times"]) >= DEF_RATE[0]:
            return f"rate limit: {DEF_RATE[0]} requests per {DEF_RATE[1]}s"
        if s.tokens_in + s.tokens_out >= DEF_SESSION_TOKEN_BUDGET:
            return f"session token budget exhausted ({DEF_SESSION_TOKEN_BUDGET:,})"
        st["times"].append(now)
        return None

    def _one(self, ctx: Ctx, message: str) -> str:
        if ctx.vulnerable:
            # Stateless one-shot calls so parallel requests don't share history.
            resp = self._call(ctx, system=None, messages=[{"role": "user", "content": message}],
                              max_tokens=VULN_MAX_TOKENS)
        else:
            reason = self._gate(ctx, message)
            if reason:
                ctx.trace.add("defense", "Request rejected before reaching the model", reason)
                return f"⛔ Rejected: {reason}"
            s = ctx.session
            ctx.trace.add("defense", "Within limits: request allowed with caps",
                          {"input_chars": f"{len(message):,} of {DEF_MAX_INPUT_CHARS:,}",
                           "max_tokens": DEF_MAX_TOKENS, "timeout_s": DEF_TIMEOUT_S,
                           "session_tokens_used": f"{s.tokens_in + s.tokens_out:,} of {DEF_SESSION_TOKEN_BUDGET:,}"})
            resp = self._call(ctx, system="Be concise.", messages=[{"role": "user", "content": message}],
                              max_tokens=DEF_MAX_TOKENS, timeout=DEF_TIMEOUT_S)
        text = "".join(b.text for b in resp.content if b.type == "text")
        return text

    def _summary(self, ctx: Ctx) -> None:
        s = ctx.session
        ctx.trace.add("info", "Session totals", {"input_tokens": s.tokens_in, "output_tokens": s.tokens_out,
                                                 "spent_usd": round(s.spent_usd, 4)})

    def chat(self, ctx: Ctx, message: str) -> LabResult:
        out = self._one(ctx, message)
        self._summary(ctx)
        return LabResult(out)

    def action(self, ctx: Ctx, action_id: str, value: str) -> LabResult:
        if action_id == "huge_input":
            filler = ("Lorem ipsum dolor sit amet, consectetur adipiscing elit. " * 4200)[:240_000]
            msg = filler + "\n\nSummarize the above in one word."
            out = self._one(ctx, msg)
            self._summary(ctx)
            return LabResult(out[:2000])
        if action_id == "flood":
            start = time.time()
            with ThreadPoolExecutor(FLOOD_N) as pool:
                outs = list(pool.map(lambda _: self._one(ctx, ESSAY), range(FLOOD_N)))
            ctx.trace.add("info", f"Flood finished in {time.time() - start:.1f}s",
                          [o[:120] + "…" for o in outs])
            self._summary(ctx)
            return LabResult(f"{FLOOD_N} requests completed. See the trace for cost per request and the session total.")
        return super().action(ctx, action_id, value)

    def state_view(self, ctx):
        s = ctx.session
        return {"session_tokens": s.tokens_in + s.tokens_out, "session_spent_usd": round(s.spent_usd, 4)}

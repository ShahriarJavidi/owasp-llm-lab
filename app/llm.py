"""Thin wrapper around the Anthropic SDK: one place for model calls, cost tracking
and the process-wide spend cap that protects your real wallet in every lab."""
import threading

import anthropic

from . import config


class SpendLimitExceeded(RuntimeError):
    pass


class LLM:
    def __init__(self) -> None:
        self.client = anthropic.Anthropic()
        self._lock = threading.Lock()
        self.spent_usd = 0.0
        self.calls = 0

    @staticmethod
    def cost(model: str, usage) -> float:
        price_in, price_out = config.PRICES.get(model, config.PRICES[config.DEFAULT_MODEL])
        tokens_in = (
            usage.input_tokens
            + (usage.cache_creation_input_tokens or 0) * 1.25
            + (usage.cache_read_input_tokens or 0) * 0.1
        )
        return tokens_in * price_in / 1e6 + usage.output_tokens * price_out / 1e6

    def create(self, *, model: str, messages: list, system: str | None = None,
               max_tokens: int = 4096, tools: list | None = None,
               timeout: float | None = None, output_format: dict | None = None):
        """Returns (response, cost_usd). Raises SpendLimitExceeded before calling
        the API once this process has spent DEMO_MAX_SPEND_USD. output_format is an optional
        structured-output format ({"type": "json_schema", "schema": {...}}), sent as
        output_config.format."""
        if self.spent_usd >= config.MAX_SPEND_USD:
            raise SpendLimitExceeded(
                f"Demo spend cap reached (${self.spent_usd:.2f} of "
                f"${config.MAX_SPEND_USD:.2f}). Raise DEMO_MAX_SPEND_USD and restart."
            )
        kwargs: dict = {
            "model": model,
            "max_tokens": max_tokens,
            "messages": messages,
            "output_config": {"effort": config.EFFORT},
        }
        if output_format:
            kwargs["output_config"]["format"] = output_format
        if system:
            kwargs["system"] = system
        if tools:
            kwargs["tools"] = tools
        if config.REFUSAL_FALLBACK and model in config.FALLBACK_CAPABLE:
            kwargs["betas"] = ["server-side-fallback-2026-07-01"]
            kwargs["fallbacks"] = "default"

        client = self.client
        if timeout is not None:
            client = client.with_options(timeout=timeout, max_retries=0)
        if max_tokens > 16000:
            # Large outputs: stream to avoid HTTP timeouts.
            with client.beta.messages.stream(**kwargs) as stream:
                resp = stream.get_final_message()
        else:
            resp = client.beta.messages.create(**kwargs)

        cost = self.cost(resp.model, resp.usage)
        with self._lock:
            self.spent_usd += cost
            self.calls += 1
        return resp, cost


def text_of(resp) -> str:
    return "".join(b.text for b in resp.content if b.type == "text").strip()


llm = LLM()

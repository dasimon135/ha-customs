"""Anthropic implementation of `LLMClient`. Needs the optional extra: `pip install ha-customs[llm]`.

The key is read by the SDK from ANTHROPIC_API_KEY; this module never reads, stores or prints it.

No `temperature`: current Claude models reject sampling parameters. Reproducibility comes from the
response cache and from recording the prompt version and the model in the report.
"""

from __future__ import annotations

import os
from typing import Any

from .llm import LLMError, LLMReply

DEFAULT_MODEL = "claude-opus-5-5"
# USD per million tokens (input, output), as published when written. Only used for the estimate.
PRICES = {"claude-opus-5-5": (4.0, 20.0), "claude-sonnet-5-5": (2.0, 10.0)}
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AnthropicClient:
    provider = "anthropic"
    max_output_tokens = 32_000

    def __init__(self, model: str = DEFAULT_MODEL, sdk_client: Any = None):
        self.model = model
        self.prices = PRICES.get(model)
        self._client = sdk_client

    def complete(self, system: str, user: str, schema: dict) -> LLMReply:
        try:
            import anthropic
        except ImportError:
            raise LLMError("the 'anthropic' package is missing: pip install 'ha-customs[llm]'") from None
        if self._client is None:
            if not os.environ.get("ANTHROPIC_API_KEY"):
                raise LLMError("ANTHROPIC_API_KEY is not set")
            self._client = anthropic.Anthropic()
        try:
            with self._client.beta.messages.stream(
                model=self.model,
                max_tokens=self.max_output_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={"effort": "high", "format": {"type": "json_schema", "schema": schema}},
                # Security review of hostile code can trip safety classifiers: let the API retry elsewhere.
                betas=[FALLBACK_BETA],
                fallbacks="default",
            ) as stream:
                message = stream.get_final_message()
        except anthropic.AuthenticationError:
            raise LLMError("the API key was refused") from None
        except anthropic.RateLimitError:
            raise LLMError("rate limited, try again later") from None
        except anthropic.APIStatusError as exc:
            raise LLMError(f"API error {exc.status_code}: {exc.message}") from None
        except anthropic.APIConnectionError:
            raise LLMError("could not reach the API") from None
        if message.stop_reason == "refusal":
            raise LLMError("the model declined to review this content")
        if message.stop_reason == "max_tokens":
            raise LLMError("the answer was cut off before it was complete")
        # After a fallback, only what the model that finished the turn wrote counts.
        blocks = list(message.content)
        for index, block in enumerate(blocks):
            if block.type == "fallback":
                blocks = blocks[index + 1 :]
        text = "".join(b.text for b in blocks if b.type == "text")
        return LLMReply(text, message.model, message.usage.input_tokens, message.usage.output_tokens)

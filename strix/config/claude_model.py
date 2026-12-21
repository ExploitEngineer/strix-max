"""LiteLLM's Anthropic route on a Claude Pro/Max subscription.

Kept out of :mod:`strix.config.models` so importing that module never loads
LiteLLM; :class:`~strix.config.models.StrixProvider` imports it on first use.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any, cast

from agents.extensions.models.litellm_model import LitellmModel
from agents.model_settings import ModelSettings

from strix.config import claude


if TYPE_CHECKING:
    from agents.items import TResponseInputItem


class ClaudeSubscriptionModel(LitellmModel):
    """Each request carries a fresh OAuth token, Claude Code's headers, and
    Claude Code's identity as the first system block. Anthropic rejects
    subscription requests without them."""

    def __init__(self, model_id: str) -> None:
        super().__init__(model=f"anthropic/{model_id}")

    async def _fetch_response(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],  # noqa: A002
        model_settings: ModelSettings,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        token = await asyncio.to_thread(claude.get_valid_token)
        # LiteLLM takes an ``sk-ant-oat`` Bearer token from the headers as the
        # credential, so the model never holds a token that may expire mid-scan.
        headers = {
            **(model_settings.extra_headers or {}),
            **claude.REQUEST_HEADERS,
            "Authorization": f"Bearer {token}",
        }
        system: list[Any] = [{"role": "system", "content": claude.SYSTEM_IDENTITY}]
        if system_instructions:
            system.append({"role": "system", "content": system_instructions})
        items = [{"role": "user", "content": input}] if isinstance(input, str) else list(input)
        # The overloads pin ``stream`` to a literal; it is passed through as given.
        return await super()._fetch_response(  # pyright: ignore[reportCallIssue, reportUnknownVariableType]
            None,
            cast("list[TResponseInputItem]", [*system, *items]),
            model_settings.resolve(ModelSettings(extra_headers=headers)),
            *args,
            **kwargs,
        )

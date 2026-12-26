"""Async provider protocol; concrete Anthropic/OpenAI adapters are migrated separately."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Protocol

from artex.llm.models import CompletionRequest, ProviderCompletion, StreamEvent


class CompletionProvider(Protocol):
    """A provider emits normalized stream events or a complete assistant turn."""

    def stream(self, request: CompletionRequest) -> AsyncIterator[StreamEvent]:
        """Stream normalized events; provider/network failures raise from iteration."""
        ...

    async def complete(self, request: CompletionRequest) -> ProviderCompletion:
        """Perform a non-streaming request and return the assembled assistant turn."""
        ...

"""Native async Anthropic Messages and OpenAI Chat Completions adapters.

Both wire formats normalize into the shared StreamEvent/Message contracts.
OpenAI Responses, Bedrock transports, provider pools and the full Go retry matrix
remain separate migration items.
"""
from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from artex.llm.models import (
    BlockType, CompletionRequest, ContentBlock, Message, MessageRole,
    ProviderCompletion, StreamEvent, StreamEventType, Usage,
)

ProviderFormat = Literal["anthropic", "openai"]
_RETRYABLE_STATUS = {408, 429, 500, 502, 503, 504}
_MAX_RESPONSE_BYTES = 64 * 1024 * 1024
_MAX_ERROR_BYTES = 1024 * 1024


class ProviderError(RuntimeError):
    """Provider transport, HTTP or response-decoding failure."""


@dataclass(slots=True)
class ProviderConfig:
    format: ProviderFormat
    model: str
    api_key: str = ""
    base_url: str = ""
    api_version: str = "2023-06-01"
    thinking_type: str = ""
    reasoning_effort: str = ""
    max_tokens_field: str = "max_tokens"
    disable_auto_cache: bool = False
    max_retries: int = 0
    retry_interval_seconds: float = 0.0
    empty_response_retries: int = 0
    empty_response_interval_seconds: float = 0.0
    proxy: str = ""
    client: httpx.AsyncClient | None = None

    def __post_init__(self) -> None:
        if self.format not in ("anthropic", "openai"):
            raise ValueError("format must be 'anthropic' or 'openai'")
        if not self.model.strip():
            raise ValueError("model is required")
        if self.max_retries < -1 or self.empty_response_retries < -1:
            raise ValueError("retry counts must be -1 (disabled) or non-negative")
        if self.retry_interval_seconds < 0 or self.empty_response_interval_seconds < 0:
            raise ValueError("retry intervals cannot be negative")
        if not self.base_url:
            if self.format == "anthropic":
                self.base_url = os.getenv("ANTHROPIC_BASE_URL", "https://api.anthropic.com")
            else:
                self.base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
        self.base_url = self.base_url.rstrip("/")
        if not self.api_key:
            env_name = "ANTHROPIC_API_KEY" if self.format == "anthropic" else "OPENAI_API_KEY"
            self.api_key = os.getenv(env_name, "")


class NativeProvider:
    """Shared HTTP/retry base for provider-specific codecs."""

    def __init__(self, config: ProviderConfig) -> None:
        self.config = config
        self._owns_client = config.client is None
        self._client = config.client or httpx.AsyncClient(
            timeout=None, proxy=config.proxy or None, follow_redirects=False
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def _post(self, path: str, body: dict[str, Any], *, stream: bool) -> httpx.Response:
        url = f"{self.config.base_url}{path}"
        headers = self._headers(stream=stream)
        payload = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        retries = 3 if self.config.max_retries == 0 else max(0, self.config.max_retries)
        for attempt in range(retries + 1):
            request = self._client.build_request("POST", url, headers=headers, content=payload)
            try:
                response = await self._client.send(request, stream=stream)
            except httpx.TransportError as exc:
                if attempt >= retries:
                    raise ProviderError(f"{self.config.format}: request failed: {exc}") from exc
                await self._sleep_retry(attempt)
                continue
            if response.status_code in _RETRYABLE_STATUS and attempt < retries:
                await response.aread()
                await response.aclose()
                await self._sleep_retry(attempt)
                continue
            if response.status_code >= 400:
                raw = (await response.aread())[:_MAX_ERROR_BYTES]
                await response.aclose()
                detail = raw.decode("utf-8", errors="replace")
                raise ProviderError(
                    f"{self.config.format}: status {response.status_code}: {detail[:2000]}"
                )
            return response
        raise ProviderError(f"{self.config.format}: request retries exhausted")

    async def _sleep_retry(self, attempt: int, *, empty: bool = False) -> None:
        configured = (
            self.config.empty_response_interval_seconds
            if empty else self.config.retry_interval_seconds
        )
        delay = configured if configured > 0 else min(0.5 * (2 ** attempt), 8.0)
        if delay > 0:
            await asyncio.sleep(delay)

    def _headers(self, *, stream: bool) -> dict[str, str]:
        raise NotImplementedError

    async def stream(self, request: CompletionRequest) -> AsyncIterator[StreamEvent]:
        raise NotImplementedError

    async def complete(self, request: CompletionRequest) -> ProviderCompletion:
        raise NotImplementedError


class AnthropicProvider(NativeProvider):
    """Anthropic Messages API adapter."""

    def _headers(self, *, stream: bool) -> dict[str, str]:
        return {
            "content-type": "application/json",
            "x-api-key": self.config.api_key,
            "anthropic-version": self.config.api_version,
            "accept": "text/event-stream" if stream else "application/json",
        }

    def build_body(self, request: CompletionRequest, *, stream: bool) -> dict[str, Any]:
        thinking = request.thinking or self.config.thinking_type
        messages = _filter_anthropic_messages(request.messages, thinking == "enabled")
        body: dict[str, Any] = {
            "model": self.config.model,
            "messages": [message.to_dict() for message in messages],
            "max_tokens": request.max_tokens or 8192,
            "stream": stream,
            "system": _anthropic_system_blocks(request),
        }
        if request.temperature is not None:
            body["temperature"] = request.temperature
        if request.stop:
            body["stop_sequences"] = list(request.stop)
        if request.tools:
            body["tools"] = [
                {"name": item.name, "description": item.description, "input_schema": item.input_schema}
                for item in request.tools
            ]
        if thinking:
            body["thinking"] = {"type": thinking}
        if self.config.reasoning_effort:
            body["output_config"] = {"effort": self.config.reasoning_effort}
        if not self.config.disable_auto_cache and not request.no_auto_cache:
            body["cache_control"] = {"type": "ephemeral"}
        return body

    async def stream(self, request: CompletionRequest) -> AsyncIterator[StreamEvent]:
        response = await self._post(
            "/v1/messages", self.build_body(request, stream=True), stream=True
        )
        try:
            async for _event_name, data in _iter_sse(response):
                if data:
                    event = _parse_anthropic_frame(data)
                    if event is not None:
                        yield event
        finally:
            await response.aclose()

    async def complete(self, request: CompletionRequest) -> ProviderCompletion:
        response = await self._post(
            "/v1/messages", self.build_body(request, stream=False), stream=False
        )
        raw = await _read_bounded(response, _MAX_RESPONSE_BYTES)
        payload = _decode_json(raw, "anthropic")
        if payload.get("type") == "error" or payload.get("error"):
            error = payload.get("error") or {}
            raise ProviderError(f"anthropic: {error.get('message', 'error response')}")
        blocks: list[ContentBlock] = []
        for block in payload.get("content", []):
            kind = block.get("type")
            if kind == "text" and block.get("text"):
                blocks.append(ContentBlock.text_block(block["text"]))
            elif kind == "thinking":
                blocks.append(ContentBlock(
                    type=BlockType.THINKING,
                    thinking=block.get("thinking", ""),
                    signature=block.get("signature", ""),
                ))
            elif kind == "redacted_thinking":
                blocks.append(ContentBlock(
                    type=BlockType.REDACTED_THINKING, data=block.get("data", "")
                ))
            elif kind == "tool_use":
                blocks.append(ContentBlock(
                    type=BlockType.TOOL_USE,
                    id=block.get("id", ""),
                    name=block.get("name", ""),
                    input=block.get("input") or {},
                ))
        return ProviderCompletion(
            message=Message(role=MessageRole.ASSISTANT, content=tuple(blocks)),
            stop_reason=payload.get("stop_reason", ""),
            usage=_anthropic_usage(payload.get("usage") or {}),
        )


def _anthropic_system_blocks(request: CompletionRequest) -> list[dict[str, Any]]:
    def join(parts: tuple[str, ...]) -> str:
        return "\n\n".join(value.strip() for value in parts if value.strip())

    if not request.system:
        return []
    boundary = request.dynamic_boundary
    if boundary <= 0:
        text = join(request.system)
        return [{"type": "text", "text": text}] if text else []
    if boundary >= len(request.system):
        text = join(request.system)
        return (
            [{"type": "text", "text": text, "cache_control": {"type": "ephemeral"}}]
            if text else []
        )
    static, dynamic = join(request.system[:boundary]), join(request.system[boundary:])
    blocks: list[dict[str, Any]] = []
    if static:
        blocks.append({
            "type": "text", "text": static, "cache_control": {"type": "ephemeral"}
        })
    if dynamic:
        blocks.append({"type": "text", "text": dynamic})
    return blocks


def _filter_anthropic_messages(
    messages: tuple[Message, ...], thinking_enabled: bool
) -> list[Message]:
    output: list[Message] = []
    for message in messages:
        blocks = list(message.content)
        if not thinking_enabled:
            blocks = [
                block for block in blocks
                if block.type not in (BlockType.THINKING, BlockType.REDACTED_THINKING)
            ]
        else:
            thinking = [
                block for block in blocks
                if block.type in (BlockType.THINKING, BlockType.REDACTED_THINKING)
            ]
            other = [
                block for block in blocks
                if block.type not in (BlockType.THINKING, BlockType.REDACTED_THINKING)
            ]
            if thinking and other:
                blocks = thinking + other
        if not blocks:
            continue
        # Thought signatures belong only to OpenAI-compatible Gemini history.
        blocks = [
            ContentBlock(
                type=block.type, text=block.text, thinking=block.thinking,
                signature=block.signature, data=block.data, id=block.id,
                name=block.name, input=block.input, tool_use_id=block.tool_use_id,
                content=block.content, is_error=block.is_error,
            )
            for block in blocks
        ]
        if output and output[-1].role == message.role:
            previous = output[-1]
            output[-1] = Message(role=previous.role, content=previous.content + tuple(blocks))
        else:
            output.append(Message(role=message.role, content=tuple(blocks)))
    return output


def _anthropic_usage(value: dict[str, Any]) -> Usage:
    cache_read = int(value.get("cache_read_input_tokens", 0) or 0)
    cache_write = int(value.get("cache_creation_input_tokens", 0) or 0)
    return Usage(
        input_tokens=int(value.get("input_tokens", 0) or 0) + cache_read + cache_write,
        output_tokens=int(value.get("output_tokens", 0) or 0),
        cache_read_tokens=cache_read,
        cache_write_tokens=cache_write,
    )


def _parse_anthropic_frame(data: str) -> StreamEvent | None:
    try:
        frame = json.loads(data)
    except json.JSONDecodeError:
        return None
    kind = frame.get("type")
    if kind == "message_start":
        usage = _anthropic_usage(frame.get("message", {}).get("usage") or {})
        usage.output_tokens = 0
        return StreamEvent(type=StreamEventType.MESSAGE_START, usage=usage)
    if kind == "content_block_start":
        block = frame.get("content_block") or {}
        if block.get("type") == "tool_use":
            return StreamEvent(
                type=StreamEventType.TOOL_USE_START,
                tool_id=block.get("id", ""),
                tool_name=block.get("name", ""),
            )
        if block.get("type") == "redacted_thinking":
            return StreamEvent(
                type=StreamEventType.REDACTED_THINKING,
                text=block.get("data", ""),
            )
    if kind == "content_block_delta":
        delta = frame.get("delta") or {}
        delta_type = delta.get("type")
        mapping = {
            "text_delta": (StreamEventType.TEXT_DELTA, "text"),
            "thinking_delta": (StreamEventType.THINKING_DELTA, "thinking"),
            "signature_delta": (StreamEventType.THINKING_SIGNATURE, "signature"),
            "input_json_delta": (StreamEventType.TOOL_INPUT_DELTA, "partial_json"),
        }
        selected = mapping.get(delta_type)
        if selected is None:
            return None
        return StreamEvent(type=selected[0], text=delta.get(selected[1], ""))
    if kind == "message_delta":
        delta = frame.get("delta") or {}
        return StreamEvent(
            type=StreamEventType.MESSAGE_DELTA,
            stop_reason=delta.get("stop_reason", ""),
            usage=_anthropic_usage(frame.get("usage") or {}),
        )
    if kind == "message_stop":
        return StreamEvent(type=StreamEventType.MESSAGE_STOP)
    if kind == "error":
        error = frame.get("error") or {}
        raise ProviderError(f"anthropic stream error: {error.get('message', 'unknown error')}")
    return None


class OpenAIChatProvider(NativeProvider):
    """OpenAI Chat Completions API adapter, not the separate Responses API."""

    def _headers(self, *, stream: bool) -> dict[str, str]:
        return {
            "content-type": "application/json",
            "authorization": f"Bearer {self.config.api_key}",
            "accept": "text/event-stream" if stream else "application/json",
        }

    def build_body(self, request: CompletionRequest, *, stream: bool) -> dict[str, Any]:
        messages = _to_openai_messages(request.system, request.messages)
        thinking_type = request.thinking or self.config.thinking_type
        thinking = bool(thinking_type or self.config.reasoning_effort)
        messages = _sanitize_openai_messages(messages, thinking)
        body: dict[str, Any] = {
            "model": self.config.model, "messages": messages, "stream": stream
        }
        if request.temperature is not None:
            body["temperature"] = request.temperature
        if request.stop:
            body["stop"] = list(request.stop)
        if request.max_tokens:
            field_name = (
                "max_completion_tokens"
                if self.config.max_tokens_field == "max_completion_tokens"
                else "max_tokens"
            )
            body[field_name] = request.max_tokens
        if request.prompt_cache_key:
            body["prompt_cache_key"] = request.prompt_cache_key
        if stream:
            body["stream_options"] = {"include_usage": True}
        if thinking_type:
            body["thinking"] = {"type": thinking_type}
        if self.config.reasoning_effort:
            body["reasoning_effort"] = self.config.reasoning_effort
        if request.tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name, "description": tool.description,
                        "parameters": tool.input_schema,
                    },
                }
                for tool in request.tools
            ]
        return body

    async def stream(self, request: CompletionRequest) -> AsyncIterator[StreamEvent]:
        empty_retries = (
            2 if self.config.empty_response_retries == 0
            else max(0, self.config.empty_response_retries)
        )
        for attempt in range(empty_retries + 1):
            response = await self._post(
                "/chat/completions", self.build_body(request, stream=True), stream=True
            )
            started: set[int] = set()
            stop_reason = ""
            usage = Usage()
            emitted = False
            try:
                async for _event_name, data in _iter_sse(response):
                    data = data.strip()
                    if not data or data == "[DONE]":
                        continue
                    events, reason, frame_usage = _parse_openai_frame(data, started)
                    if reason:
                        stop_reason = reason
                    if frame_usage is not None:
                        usage = frame_usage
                    for event in events:
                        emitted = True
                        yield event
            finally:
                await response.aclose()
            if not emitted and stop_reason in ("end_turn", "") and attempt < empty_retries:
                await self._sleep_retry(attempt, empty=True)
                continue
            yield StreamEvent(
                type=StreamEventType.MESSAGE_DELTA,
                stop_reason=stop_reason,
                usage=usage,
            )
            yield StreamEvent(type=StreamEventType.MESSAGE_STOP)
            return

    async def complete(self, request: CompletionRequest) -> ProviderCompletion:
        empty_retries = (
            2 if self.config.empty_response_retries == 0
            else max(0, self.config.empty_response_retries)
        )
        for attempt in range(empty_retries + 1):
            response = await self._post(
                "/chat/completions", self.build_body(request, stream=False), stream=False
            )
            raw = await _read_bounded(response, _MAX_RESPONSE_BYTES)
            payload = _decode_json(raw, "openai")
            if payload.get("error"):
                raise ProviderError(f"openai: {payload['error'].get('message', 'error response')}")
            choices = payload.get("choices") or []
            if not choices:
                raise ProviderError("openai: empty response (no choices)")
            choice = choices[0]
            message = _openai_message(choice.get("message") or {})
            stop_reason = _map_openai_finish(choice.get("finish_reason", ""))
            usage = _openai_usage(payload.get("usage") or {})
            if not message.content and stop_reason in ("end_turn", "") and attempt < empty_retries:
                await self._sleep_retry(attempt, empty=True)
                continue
            return ProviderCompletion(message=message, stop_reason=stop_reason, usage=usage)
        raise ProviderError("openai: empty response retries exhausted")


def _to_openai_messages(
    system: tuple[str, ...], messages: tuple[Message, ...]
) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    system_text = "\n\n".join(part.strip() for part in system if part.strip())
    if system_text:
        output.append({"role": "system", "content": system_text})
    for message in messages:
        if message.role is MessageRole.ASSISTANT:
            text, reasoning = "", ""
            calls: list[dict[str, Any]] = []
            for block in message.content:
                if block.type is BlockType.TEXT:
                    text += block.text
                elif block.type is BlockType.THINKING:
                    reasoning += block.thinking
                elif block.type is BlockType.TOOL_USE:
                    args = json.dumps(
                        block.input if block.input is not None else {},
                        separators=(",", ":"),
                    )
                    call: dict[str, Any] = {
                        "id": block.id,
                        "type": "function",
                        "function": {"name": block.name, "arguments": args},
                    }
                    if block.thought_signature:
                        call["extra_content"] = {
                            "google": {"thought_signature": block.thought_signature}
                        }
                    calls.append(call)
            row: dict[str, Any] = {"role": "assistant"}
            if text or not calls:
                row["content"] = text or "…"
            if reasoning:
                row["reasoning_content"] = reasoning
            if calls:
                row["tool_calls"] = calls
            output.append(row)
        else:
            text = ""
            tool_rows: list[dict[str, Any]] = []
            for block in message.content:
                if block.type is BlockType.TEXT:
                    text += block.text
                elif block.type is BlockType.TOOL_RESULT:
                    tool_rows.append({
                        "role": "tool",
                        "tool_call_id": block.tool_use_id,
                        "content": "".join(
                            item.text for item in block.content if item.type is BlockType.TEXT
                        ),
                    })
            output.extend(tool_rows)
            if text:
                output.append({"role": "user", "content": text})
    return output


def _sanitize_openai_messages(
    messages: list[dict[str, Any]], thinking: bool
) -> list[dict[str, Any]]:
    responded = {
        row.get("tool_call_id") for row in messages
        if row.get("role") == "tool" and row.get("tool_call_id")
    }
    for row in messages:
        if row.get("role") != "assistant" or not row.get("tool_calls"):
            continue
        row["tool_calls"] = [
            call for call in row["tool_calls"] if call.get("id") in responded
        ]
        if not row.get("tool_calls"):
            row.pop("tool_calls", None)
        if thinking and row.get("tool_calls") and not row.get("reasoning_content"):
            row["reasoning_content"] = "(reasoning elided by context compaction)"
        if not row.get("content") and not row.get("tool_calls"):
            row["content"] = "…"
    surviving = {
        call.get("id") for row in messages if row.get("role") == "assistant"
        for call in row.get("tool_calls", [])
    }
    return [
        row for row in messages
        if not (row.get("role") == "tool" and row.get("tool_call_id") not in surviving)
    ]


def _openai_usage(value: dict[str, Any]) -> Usage:
    details = value.get("prompt_tokens_details") or {}
    return Usage(
        input_tokens=int(value.get("prompt_tokens", 0) or 0),
        output_tokens=int(value.get("completion_tokens", 0) or 0),
        cache_read_tokens=int(details.get("cached_tokens", 0) or 0),
    )


def _openai_message(value: dict[str, Any]) -> Message:
    blocks: list[ContentBlock] = []
    reasoning = (
        value.get("reasoning_content") or value.get("reasoning")
        or value.get("reasoning_text") or ""
    )
    if reasoning:
        blocks.append(ContentBlock(type=BlockType.THINKING, thinking=reasoning))
    text = value.get("content")
    if isinstance(text, str) and text:
        blocks.append(ContentBlock.text_block(text))
    elif value.get("refusal"):
        blocks.append(ContentBlock.text_block(value["refusal"]))
    for call in value.get("tool_calls") or []:
        function = call.get("function") or {}
        raw = function.get("arguments") or "{}"
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else raw
        except json.JSONDecodeError:
            parsed = {}
        extra = call.get("extra_content") or {}
        google = extra.get("google") or {}
        blocks.append(ContentBlock(
            type=BlockType.TOOL_USE,
            id=call.get("id", ""),
            name=function.get("name", ""),
            input=parsed,
            thought_signature=google.get("thought_signature", ""),
        ))
    return Message(role=MessageRole.ASSISTANT, content=tuple(blocks))


def _parse_openai_frame(
    data: str, started: set[int]
) -> tuple[list[StreamEvent], str, Usage | None]:
    try:
        frame = json.loads(data)
    except json.JSONDecodeError:
        return [], "", None
    usage = _openai_usage(frame["usage"]) if isinstance(frame.get("usage"), dict) else None
    choices = frame.get("choices") or []
    if not choices:
        return [], "", usage
    choice = choices[0]
    delta = choice.get("delta") or {}
    events: list[StreamEvent] = []
    reasoning = (
        delta.get("reasoning_content") or delta.get("reasoning")
        or delta.get("reasoning_text") or ""
    )
    if reasoning:
        events.append(StreamEvent(type=StreamEventType.THINKING_DELTA, text=reasoning))
    if delta.get("content"):
        events.append(StreamEvent(type=StreamEventType.TEXT_DELTA, text=delta["content"]))
    if delta.get("refusal"):
        events.append(StreamEvent(type=StreamEventType.TEXT_DELTA, text=delta["refusal"]))
    for call in delta.get("tool_calls") or []:
        index = int(call.get("index", 0))
        function = call.get("function") or {}
        if index not in started and (call.get("id") or function.get("name")):
            started.add(index)
            events.append(StreamEvent(
                type=StreamEventType.TOOL_USE_START,
                tool_id=call.get("id", ""),
                tool_name=function.get("name", ""),
                tool_index=index,
            ))
        if function.get("arguments"):
            events.append(StreamEvent(
                type=StreamEventType.TOOL_INPUT_DELTA,
                text=function["arguments"],
                tool_index=index,
            ))
        signature = (
            ((call.get("extra_content") or {}).get("google") or {}).get("thought_signature", "")
        )
        if signature:
            events.append(StreamEvent(
                type=StreamEventType.TOOL_USE_SIGNATURE,
                text=signature,
                tool_index=index,
            ))
    return events, _map_openai_finish(choice.get("finish_reason", "")), usage


def _map_openai_finish(reason: str) -> str:
    return {
        "tool_calls": "tool_use",
        "stop": "end_turn",
        "length": "max_tokens",
    }.get(reason, reason)


async def _iter_sse(response: httpx.Response) -> AsyncIterator[tuple[str, str]]:
    event_name = ""
    data_lines: list[str] = []
    async for line in response.aiter_lines():
        if line == "":
            if event_name or data_lines:
                yield event_name, "\n".join(data_lines)
            event_name, data_lines = "", []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("event:"):
            event_name = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if event_name or data_lines:
        yield event_name, "\n".join(data_lines)


async def _read_bounded(response: httpx.Response, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    try:
        async for chunk in response.aiter_bytes():
            total += len(chunk)
            if total > limit:
                raise ProviderError(f"response body exceeds {limit} bytes")
            chunks.append(chunk)
    finally:
        await response.aclose()
    return b"".join(chunks)


def _decode_json(raw: bytes, provider: str) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        preview = raw[:500].decode("utf-8", errors="replace")
        raise ProviderError(f"{provider}: invalid JSON response: {exc}; body={preview}") from exc
    if not isinstance(value, dict):
        raise ProviderError(f"{provider}: response must be a JSON object")
    return value


def create_provider(config: ProviderConfig) -> NativeProvider:
    """Construct one of the implemented native provider adapters."""
    if config.format == "anthropic":
        return AnthropicProvider(config)
    if config.format == "openai":
        return OpenAIChatProvider(config)
    raise ValueError(f"unsupported provider format: {config.format}")

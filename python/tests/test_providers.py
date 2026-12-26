from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from artex.llm.accumulator import StreamAccumulator
from artex.llm.models import CompletionRequest, Message, StreamEventType, ToolSchema, Usage
from artex.llm.providers import AnthropicProvider, OpenAIChatProvider, ProviderConfig, ProviderError


def _client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=None)


def test_anthropic_body_preserves_system_cache_boundary_and_tool_schema():
    client = _client(lambda request: httpx.Response(200, json={}))
    provider = AnthropicProvider(ProviderConfig(
        format="anthropic", model="claude-test", api_key="secret", client=client,
    ))
    request = CompletionRequest(
        system=("static instructions", "", "dynamic task"),
        messages=(Message.user_text("hello"),),
        tools=(ToolSchema("Read", "read files", {"type": "object"}),),
        max_tokens=2048,
        dynamic_boundary=1,
    )
    body = provider.build_body(request, stream=True)
    assert body["system"] == [
        {"type": "text", "text": "static instructions", "cache_control": {"type": "ephemeral"}},
        {"type": "text", "text": "dynamic task"},
    ]
    assert body["tools"][0]["input_schema"] == {"type": "object"}
    assert body["max_tokens"] == 2048
    assert body["stream"] is True
    assert body["cache_control"] == {"type": "ephemeral"}
    asyncio.run(client.aclose())


def test_anthropic_stream_normalizes_text_usage_and_stop_reason():
    frames = [
        {"type": "message_start", "message": {"usage": {
            "input_tokens": 10, "output_tokens": 1,
            "cache_read_input_tokens": 3, "cache_creation_input_tokens": 2,
        }}},
        {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "hello"}},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {
            "input_tokens": 10, "output_tokens": 4,
            "cache_read_input_tokens": 3, "cache_creation_input_tokens": 2,
        }},
        {"type": "message_stop"},
    ]
    stream = "".join(f"event: {frame['type']}\ndata: {json.dumps(frame)}\n\n" for frame in frames)

    def handler(request):
        assert request.url.path == "/v1/messages"
        assert request.headers["x-api-key"] == "secret"
        assert request.headers["anthropic-version"] == "2023-06-01"
        return httpx.Response(200, content=stream, headers={"content-type": "text/event-stream"})

    async def run():
        client = _client(handler)
        provider = AnthropicProvider(ProviderConfig(
            format="anthropic", model="claude-test", api_key="secret", client=client,
        ))
        events = [event async for event in provider.stream(CompletionRequest(
            system=(), messages=(Message.user_text("hi"),),
        ))]
        acc = StreamAccumulator()
        for event in events:
            acc.add(event)
        assert acc.message().text() == "hello"
        assert acc.stop_reason == "end_turn"
        assert acc.usage == Usage(
            input_tokens=15, output_tokens=4, cache_read_tokens=3, cache_write_tokens=2
        )
        await client.aclose()

    asyncio.run(run())


def test_anthropic_complete_parses_tool_use_thinking_and_cache_usage():
    payload = {
        "type": "message",
        "content": [
            {"type": "thinking", "thinking": "reason", "signature": "sig"},
            {"type": "text", "text": "answer"},
            {"type": "tool_use", "id": "tool-1", "name": "Read", "input": {"path": "a"}},
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 7, "output_tokens": 5, "cache_read_input_tokens": 2},
    }

    async def run():
        client = _client(lambda request: httpx.Response(200, json=payload))
        provider = AnthropicProvider(ProviderConfig(
            format="anthropic", model="claude-test", client=client,
        ))
        result = await provider.complete(CompletionRequest(
            system=(), messages=(Message.user_text("x"),),
        ))
        assert result.stop_reason == "tool_use"
        assert result.message.content[0].signature == "sig"
        assert result.message.content[2].input == {"path": "a"}
        assert result.usage.input_tokens == 9
        await client.aclose()

    asyncio.run(run())


def test_openai_body_maps_messages_thinking_and_one_token_cap_field():
    client = _client(lambda request: httpx.Response(200, json={}))
    provider = OpenAIChatProvider(ProviderConfig(
        format="openai", model="gpt-test",
        max_tokens_field="max_completion_tokens", client=client,
    ))
    request = CompletionRequest(
        system=("sys",),
        messages=(Message.user_text("hello"),),
        max_tokens=100,
        tools=(ToolSchema("Read", "read", {"type": "object"}),),
        thinking="enabled",
        prompt_cache_key="stable-key",
    )
    body = provider.build_body(request, stream=True)
    assert body["messages"][0] == {"role": "system", "content": "sys"}
    assert body["messages"][1] == {"role": "user", "content": "hello"}
    assert body["max_completion_tokens"] == 100
    assert "max_tokens" not in body
    assert body["prompt_cache_key"] == "stable-key"
    assert body["stream_options"] == {"include_usage": True}
    assert body["thinking"] == {"type": "enabled"}
    assert body["tools"][0]["function"]["name"] == "Read"
    asyncio.run(client.aclose())


def test_openai_stream_normalizes_reasoning_tool_calls_and_usage_only_chunk():
    chunks = [
        {"choices": [{"delta": {"reasoning_content": "think"}, "finish_reason": None}]},
        {"choices": [{"delta": {"tool_calls": [{
            "index": 0, "id": "call-1", "type": "function",
            "function": {"name": "Read", "arguments": '{"path":'},
        }]}, "finish_reason": None}]},
        {"choices": [{"delta": {"tool_calls": [{
            "index": 0, "function": {"arguments": '"README.md"}'},
        }]}, "finish_reason": None}]},
        {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
        {"choices": [], "usage": {
            "prompt_tokens": 10, "completion_tokens": 4,
            "prompt_tokens_details": {"cached_tokens": 2},
        }},
    ]
    stream = "".join(f"data: {json.dumps(chunk)}\n\n" for chunk in chunks) + "data: [DONE]\n\n"

    def handler(request):
        assert request.url.path == "/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer token"
        return httpx.Response(200, content=stream, headers={"content-type": "text/event-stream"})

    async def run():
        client = _client(handler)
        provider = OpenAIChatProvider(ProviderConfig(
            format="openai", model="gpt-test", api_key="token", client=client,
        ))
        events = [event async for event in provider.stream(CompletionRequest(
            system=(), messages=(Message.user_text("read"),),
        ))]
        acc = StreamAccumulator()
        for event in events:
            acc.add(event)
        message = acc.message()
        assert message.content[0].thinking == "think"
        assert message.content[1].input == {"path": "README.md"}
        assert acc.stop_reason == "tool_use"
        assert acc.usage == Usage(input_tokens=10, output_tokens=4, cache_read_tokens=2)
        await client.aclose()

    asyncio.run(run())


def test_openai_complete_parses_refusal_and_reasoning():
    payload = {"choices": [{"message": {
        "reasoning": "short thought", "refusal": "I cannot help with that",
    }, "finish_reason": "stop"}], "usage": {"prompt_tokens": 5, "completion_tokens": 2}}

    async def run():
        client = _client(lambda request: httpx.Response(200, json=payload))
        provider = OpenAIChatProvider(ProviderConfig(format="openai", model="gpt-test", client=client))
        result = await provider.complete(CompletionRequest(
            system=(), messages=(Message.user_text("x"),),
        ))
        assert result.stop_reason == "end_turn"
        assert result.message.content[0].thinking == "short thought"
        assert result.message.content[1].text == "I cannot help with that"
        await client.aclose()

    asyncio.run(run())


def test_provider_http_error_is_surfaced_with_status_and_body():
    async def run():
        client = _client(lambda request: httpx.Response(401, text='{"error":{"message":"bad key"}}'))
        provider = OpenAIChatProvider(ProviderConfig(
            format="openai", model="gpt-test", client=client, max_retries=-1,
        ))
        with pytest.raises(ProviderError, match="status 401"):
            await provider.complete(CompletionRequest(
                system=(), messages=(Message.user_text("x"),),
            ))
        await client.aclose()

    asyncio.run(run())


def test_anthropic_strips_disabled_thinking_and_merges_adjacent_roles():
    client = _client(lambda request: httpx.Response(200, json={}))
    provider = AnthropicProvider(ProviderConfig(
        format="anthropic", model="claude-test", client=client,
    ))
    from artex.llm.models import BlockType, ContentBlock, Message, MessageRole

    messages = (
        Message(role=MessageRole.USER, content=(ContentBlock.text_block("one"),)),
        Message(role=MessageRole.ASSISTANT, content=(
            ContentBlock(type=BlockType.THINKING, thinking="hidden"),
        )),
        Message(role=MessageRole.USER, content=(ContentBlock.text_block("two"),)),
    )
    body = provider.build_body(
        CompletionRequest(system=(), messages=messages, thinking="disabled"),
        stream=False,
    )
    assert len(body["messages"]) == 1
    assert [block["text"] for block in body["messages"][0]["content"]] == ["one", "two"]
    asyncio.run(client.aclose())


def test_openai_provider_drops_orphaned_tool_calls_before_serializing_history():
    client = _client(lambda request: httpx.Response(200, json={}))
    provider = OpenAIChatProvider(ProviderConfig(
        format="openai", model="gpt-test", client=client,
    ))
    from artex.llm.models import BlockType, ContentBlock, Message, MessageRole

    assistant = Message(role=MessageRole.ASSISTANT, content=(
        ContentBlock(type=BlockType.TOOL_USE, id="orphan", name="Read", input={"path": "x"}),
    ))
    body = provider.build_body(
        CompletionRequest(system=(), messages=(assistant,)),
        stream=False,
    )
    assert body["messages"][0]["content"] == "…"
    assert "tool_calls" not in body["messages"][0]
    asyncio.run(client.aclose())


def test_openai_tool_signature_is_replayed_in_google_extension():
    client = _client(lambda request: httpx.Response(200, json={}))
    provider = OpenAIChatProvider(ProviderConfig(
        format="openai", model="gpt-test", client=client,
    ))
    from artex.llm.models import BlockType, ContentBlock, Message, MessageRole

    assistant = Message(role=MessageRole.ASSISTANT, content=(
        ContentBlock(
            type=BlockType.TOOL_USE, id="id-1", name="Read",
            input={"p": "x"}, thought_signature="opaque-signature",
        ),
    ))
    tool_result = Message(role=MessageRole.USER, content=(
        ContentBlock.tool_result_text("id-1", "data"),
    ))
    body = provider.build_body(
        CompletionRequest(system=(), messages=(assistant, tool_result)),
        stream=False,
    )
    call = body["messages"][0]["tool_calls"][0]
    assert call["extra_content"]["google"]["thought_signature"] == "opaque-signature"
    assert body["messages"][1]["role"] == "tool"
    asyncio.run(client.aclose())

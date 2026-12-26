from artex.llm.models import BlockType, ContentBlock, Message, MessageRole, Usage


def test_thinking_block_keeps_empty_thinking_field_for_replay() -> None:
    block = ContentBlock(type=BlockType.THINKING, thinking="", signature="opaque")
    assert block.to_dict() == {
        "type": "thinking", "thinking": "", "signature": "opaque"
    }


def test_tool_result_round_trip_and_tool_use_selection() -> None:
    tool_use = ContentBlock(
        type=BlockType.TOOL_USE, id="call-1", name="Read", input={"path": "README.md"}
    )
    result = ContentBlock.tool_result_text("call-1", "file contents")
    message = Message(role=MessageRole.ASSISTANT, content=(tool_use, result))
    restored = Message.from_dict(message.to_dict())
    assert restored.tool_uses() == (tool_use,)
    assert restored.content[1].tool_use_id == "call-1"


def test_usage_add_and_echo_merge_have_different_semantics() -> None:
    usage = Usage(input_tokens=10, output_tokens=2, cache_read_tokens=4)
    usage.merge_echo(Usage(input_tokens=10, output_tokens=3, cache_read_tokens=4))
    assert usage == Usage(input_tokens=10, output_tokens=5, cache_read_tokens=4)
    usage.add(Usage(input_tokens=2, output_tokens=1, cache_write_tokens=3))
    assert usage == Usage(input_tokens=12, output_tokens=6, cache_read_tokens=4, cache_write_tokens=3)

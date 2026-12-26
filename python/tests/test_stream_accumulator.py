from artex.llm.accumulator import StreamAccumulator
from artex.llm.models import StreamEvent, StreamEventType, Usage


def test_text_thinking_and_signed_empty_thinking_blocks_keep_order():
    acc = StreamAccumulator()
    acc.add(StreamEvent(type=StreamEventType.TEXT_DELTA, text="answer"))
    acc.add(StreamEvent(type=StreamEventType.THINKING_SIGNATURE, text="sig"))
    acc.add(StreamEvent(type=StreamEventType.TEXT_DELTA, text="more"))
    message = acc.message()
    assert [block.type.value for block in message.content] == ["text", "thinking", "text"]
    assert message.content[1].thinking == ""
    assert message.content[1].signature == "sig"


def test_tool_input_is_assembled_and_malformed_json_falls_back_to_object():
    acc = StreamAccumulator()
    acc.add(StreamEvent(type=StreamEventType.TOOL_USE_START, tool_id="t1", tool_name="Read"))
    acc.add(StreamEvent(type=StreamEventType.TOOL_INPUT_DELTA, text='{"path":'))
    acc.add(StreamEvent(type=StreamEventType.TOOL_INPUT_DELTA, text='"README.md"}'))
    acc.add(StreamEvent(type=StreamEventType.TOOL_USE_START, tool_id="t2", tool_name="Bad"))
    acc.add(StreamEvent(type=StreamEventType.TOOL_INPUT_DELTA, text="{bad"))
    message = acc.message()
    assert message.content[0].input == {"path": "README.md"}
    assert message.content[1].input == {}


def test_indexed_tool_signatures_attach_to_the_matching_call():
    acc = StreamAccumulator()
    acc.add(StreamEvent(type=StreamEventType.TOOL_USE_START, tool_id="a", tool_name="A", tool_index=0))
    acc.add(StreamEvent(type=StreamEventType.TOOL_INPUT_DELTA, text="{}"))
    acc.add(StreamEvent(type=StreamEventType.TOOL_USE_START, tool_id="b", tool_name="B", tool_index=1))
    acc.add(StreamEvent(type=StreamEventType.TOOL_INPUT_DELTA, text="{}"))
    acc.add(StreamEvent(type=StreamEventType.TOOL_USE_SIGNATURE, text="sig-a", tool_index=0))
    acc.add(StreamEvent(type=StreamEventType.TOOL_USE_SIGNATURE, text="sig-b", tool_index=1))
    message = acc.message()
    assert [block.thought_signature for block in message.content] == ["sig-a", "sig-b"]


def test_provider_usage_echo_is_deduplicated_within_a_turn():
    acc = StreamAccumulator()
    acc.add(StreamEvent(
        type=StreamEventType.MESSAGE_START,
        usage=Usage(input_tokens=100, output_tokens=0, cache_read_tokens=25),
    ))
    acc.add(StreamEvent(
        type=StreamEventType.MESSAGE_DELTA,
        usage=Usage(input_tokens=100, output_tokens=8, cache_read_tokens=25),
    ))
    assert acc.usage == Usage(input_tokens=100, output_tokens=8, cache_read_tokens=25)

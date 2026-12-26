import pytest

from artex.tools.schema import ToolInputError, validate_tool_input


SCHEMA = {
    "type": "object",
    "required": ["path", "limit"],
    "properties": {
        "path": {"type": "string"},
        "limit": {"type": "integer"},
        "tags": {"type": "array", "items": {"type": "string"}},
    },
}


def test_schema_accepts_valid_input_and_tolerates_unknown_fields() -> None:
    result = validate_tool_input(SCHEMA, b'{"path":"README.md","limit":10,"extra":true}')
    assert result["path"] == "README.md"


def test_schema_checks_required_and_nested_types() -> None:
    with pytest.raises(ToolInputError, match="missing required property"):
        validate_tool_input(SCHEMA, b'{"path":"README.md"}')
    with pytest.raises(ToolInputError, match=r"tags\[0\]: expected string"):
        validate_tool_input(SCHEMA, b'{"path":"README.md","limit":1,"tags":[2]}')


def test_schema_rejects_bool_as_number_and_invalid_json() -> None:
    with pytest.raises(ToolInputError, match="expected integer"):
        validate_tool_input(SCHEMA, b'{"path":"x","limit":true}')
    with pytest.raises(ToolInputError, match="not valid JSON"):
        validate_tool_input(SCHEMA, b"{broken")

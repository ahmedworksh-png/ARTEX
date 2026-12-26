from __future__ import annotations

import pytest

from artex.reporting.markdown import reindent_markdown_headings

_FENCE = chr(96) * 3


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("# Summary\n\n## Detail\n", "#### Summary\n\n##### Detail\n"),
        ("## Detail\n", "#### Detail\n"),
        ("###### Existing\n", "###### Existing\n"),
        ("# A\n\n###### B\n", "###### A\n\n###### B\n"),
        ("Text with # hashes\n\n## Heading\n", "Text with # hashes\n\n#### Heading\n"),
        (_FENCE + "md\n# Code\n" + _FENCE + "\n\n# Report\n",
         _FENCE + "md\n# Code\n" + _FENCE + "\n\n#### Report\n"),
        ("    # Indented code\n\n# Report\n", "    # Indented code\n\n#### Report\n"),
        ("- item\n  ## Nested heading\n", "- item\n  #### Nested heading\n"),
        ("> ## Quoted heading\n", "> #### Quoted heading\n"),
        ("- > ## Nested quote heading\n", "- > #### Nested quote heading\n"),
        ("> - ## Nested list heading\n", "> - #### Nested list heading\n"),
        ("## Heading ##\n", "#### Heading ##\n"),
        ("##\tOverview\n", "####\tOverview\n"),
        ("##\n", "####\n"),
        ("## ##\n", "#### ##\n"),
        ("- ##\n", "- ####\n"),
        ("- > ##\n", "- > ####\n"),
        ("## Long\nheading\n---\n", "#### Long heading\n\n"),
        ("Long\ntitle\n---\n", "#### Long title\n\n"),
        ("Title with literal ###\n---\n", r"#### Title with literal \###" + "\n\n"),
        ("Title with literal ###\n===\n", r"#### Title with literal \###" + "\n\n"),
        ("# A\r\n\r\n## B\r\n", "#### A\r\n\r\n##### B\r\n"),
        ("# A\r\r## B\r", "#### A\r\r##### B\r"),
        ("# A\n\n## B\n", "#### A\n\n##### B\n"),
        ("No headings here\r\nJust text.\r\n", "No headings here\r\nJust text.\r\n"),
        ("###### Deep\n", "###### Deep\n"),
    ],
)
def test_reindent_markdown_headings(body: str, expected: str):
    assert reindent_markdown_headings(body, 4) == expected


def test_reindent_relative_hierarchy_and_caps_at_h6():
    body = "# One\n\n### Two\n\n## Three\n\n###### Four\n"
    assert reindent_markdown_headings(body, 3) == (
        "### One\n\n##### Two\n\n#### Three\n\n###### Four\n"
    )


def test_min_depth_outside_supported_range_leaves_document_unchanged():
    body = "# Title\n"
    assert reindent_markdown_headings(body, 1) == body
    assert reindent_markdown_headings(body, 7) == body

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
        ("## H2\n\n###### H6", "#### H2\n\n###### H6"),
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
        ("Long\ntitle\n---\n\ntext", "#### Long title\n\ntext"),
        ("Long\ntitle\n---\n", "#### Long title\n"),
        ("Title with literal ###\n---\n", r"#### Title with literal \###" + "\n"),
        ("Title with literal ###\n===\n", r"#### Title with literal \###" + "\n"),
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


def test_source_list_fence_and_container_boundaries():
    cases = (
        (
            "## Overview\n\n- " + _FENCE + "sh\n  # keep\n  " + _FENCE + "\n\n## Fix",
            "#### Overview\n\n- " + _FENCE + "sh\n  # keep\n  " + _FENCE + "\n\n#### Fix",
        ),
        (
            "## Overview\n\n1. " + _FENCE + "sh\n   ## keep\n   " + _FENCE + "\n\n## Fix",
            "#### Overview\n\n1. " + _FENCE + "sh\n   ## keep\n   " + _FENCE + "\n\n#### Fix",
        ),
        (
            "## Overview\n\n-   " + _FENCE + "sh\n    # keep\n    " + _FENCE + "\n\n## Fix",
            "#### Overview\n\n-   " + _FENCE + "sh\n    # keep\n    " + _FENCE + "\n\n#### Fix",
        ),
        (
            "## Overview\n\n> ## Quoted\n> " + _FENCE + "\n> # code\n> " + _FENCE,
            "#### Overview\n\n> #### Quoted\n> " + _FENCE + "\n> # code\n> " + _FENCE,
        ),
        (
            "## Overview\n\n- " + _FENCE + "sh\n  echo ok\n\n## Fix",
            "#### Overview\n\n- " + _FENCE + "sh\n  echo ok\n\n#### Fix",
        ),
        (
            "## Overview\n\n-     " + _FENCE + "sh\n\n  ## Fix",
            "#### Overview\n\n-     " + _FENCE + "sh\n\n  #### Fix",
        ),
    )
    for body, expected in cases:
        assert reindent_markdown_headings(body, 4) == expected


def test_setext_hard_break_and_heading_levels_match_source():
    hard_break = "Foo" + chr(92) + "\nBar\n---\n\n## B"
    assert reindent_markdown_headings("Title\n=====\n\n## Sub", 4) == (
        "#### Title\n\n##### Sub"
    )
    assert reindent_markdown_headings("Title\n-----\n\n## B", 4) == (
        "#### Title\n\n#### B"
    )
    assert reindent_markdown_headings(hard_break, 4) == (
        "#### Foo Bar\n\n#### B"
    )


def test_empty_heading_does_not_capture_code_block_content():
    body = "##\n\n" + _FENCE + "\n##\n" + _FENCE + "\n\n## Fix"
    expected = "####\n\n" + _FENCE + "\n##\n" + _FENCE + "\n\n#### Fix"
    assert reindent_markdown_headings(body, 4) == expected

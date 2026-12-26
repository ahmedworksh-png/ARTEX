"""CommonMark-aware Markdown transformations used by ARTEX report rendering."""
from __future__ import annotations

from dataclasses import dataclass
from markdown_it import MarkdownIt


@dataclass(frozen=True, slots=True)
class _Edit:
    start: int
    end: int
    depth: int
    tail: str = ""


def _line_body(line: str) -> str:
    if line.endswith("\r\n"):
        return line[:-2]
    if line.endswith("\n") or line.endswith("\r"):
        return line[:-1]
    return line


def _list_marker_end(value: str) -> int:
    if not value:
        return 0
    if len(value) >= 2 and value[0] in "-*+" and value[1] in " \t":
        index = 1
    else:
        index = 0
        while index < len(value) and index < 9 and value[index].isascii() and value[index].isdigit():
            index += 1
        if index == 0 or index >= len(value) or value[index] not in ".)":
            return 0
        index += 1
        if index >= len(value) or value[index] not in " \t":
            return 0
    while index < len(value) and value[index] in " \t":
        index += 1
    return index


def _container_prefix_end(line: str) -> int:
    """Return the source position just after nested quote/list prefixes."""
    index = 0
    while True:
        before = index
        while index < len(line) and line[index] in " \t":
            index += 1
        if index < len(line) and line[index] == ">":
            index += 1
            if index < len(line) and line[index] in " \t":
                index += 1
            continue
        consumed = _list_marker_end(line[index:])
        if consumed:
            index += consumed
            continue
        return index


def _atx_edit(line: str, offset: int, depth: int) -> _Edit | None:
    body = _line_body(line)
    marker = _container_prefix_end(body)
    end = marker
    while end < len(body) and body[end] == "#":
        end += 1
    if end - marker != depth:
        return None
    return _Edit(offset + marker, offset + end, depth)


def _escape_setext_trailing_hashes(title: str) -> str:
    index = len(title) - 1
    while index >= 0 and title[index] == "#":
        index -= 1
    if index < len(title) - 1 and (index < 0 or title[index] in " \t"):
        return title[: index + 1] + "\\" + title[index + 1 :]
    return title


def _setext_edit(
    lines: list[str], offsets: list[int], start_line: int, end_line: int, depth: int
) -> _Edit:
    """Convert a Setext heading to ATX while retaining its title text."""
    first_body = _line_body(lines[start_line])
    first_prefix = _container_prefix_end(first_body)
    parts: list[str] = []
    for line_number in range(start_line, end_line - 1):
        raw = _line_body(lines[line_number])
        prefix = _container_prefix_end(raw)
        part = raw[prefix:].rstrip(" \t")
        if line_number < end_line - 2:
            part = part.removesuffix("\\")
        parts.append(part)
    title = _escape_setext_trailing_hashes(" ".join(parts))
    start = offsets[start_line] + first_prefix
    end = offsets[end_line - 1] + len(_line_body(lines[end_line - 1]))
    return _Edit(start, end, depth, " " + title)


def reindent_markdown_headings(body: str, min_depth: int) -> str:
    """Shift Markdown headings so the shallowest reaches min_depth, capped at H6.

    CommonMark parsing protects code blocks, HTML blocks and literal hash text.
    ATX headings retain their source spelling and line endings. Setext headings
    become ATX headings so their levels can be shifted while retaining hierarchy.
    """
    if min_depth <= 1 or min_depth > 6:
        return body
    lines = body.splitlines(keepends=True)
    if not lines:
        return body

    offsets: list[int] = []
    cursor = 0
    for line in lines:
        offsets.append(cursor)
        cursor += len(line)

    tokens = MarkdownIt("commonmark", {"html": True}).parse(body)
    edits: list[_Edit] = []
    minimum = 7
    for token in tokens:
        if token.type != "heading_open" or not token.map:
            continue
        depth = int(token.tag[1:])
        minimum = min(minimum, depth)
        start_line, end_line = token.map
        if start_line < 0 or start_line >= len(lines):
            continue
        source_line = _line_body(lines[start_line])
        prefix = _container_prefix_end(source_line)
        if source_line[prefix:].startswith("#"):
            edit = _atx_edit(lines[start_line], offsets[start_line], depth)
            if edit is not None:
                edits.append(edit)
        elif end_line > start_line and end_line <= len(lines):
            edits.append(_setext_edit(lines, offsets, start_line, end_line, depth))

    if minimum >= min_depth or not edits:
        return body
    shift = min_depth - minimum
    edits.sort(key=lambda item: item.start)

    output: list[str] = []
    previous = 0
    for edit in edits:
        if edit.start < previous:
            continue
        output.append(body[previous:edit.start])
        output.append("#" * min(edit.depth + shift, 6))
        output.append(edit.tail)
        previous = edit.end
    output.append(body[previous:])
    return "".join(output)

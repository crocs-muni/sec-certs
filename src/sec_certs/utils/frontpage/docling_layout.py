"""
Rebuild a two-column ``label | value`` table from the positions of Docling text blocks.

Docling often finds no table on a summary page and emits its cells as loose blocks out of order. Each block
keeps its position, though: labels share a left column, and a value belongs to the nearest label above it.

Coordinates are PDF points from the bottom left, so a larger top is higher up.
"""

from __future__ import annotations

import re
import statistics
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from sec_certs.utils.frontpage.base import _DOCLING_FURNITURE_LABELS, _clean

LabelMatcher = Callable[[str], "re.Match[str] | None"]

# How far (in points) a label may sit from the label column
_LABEL_COLUMN_SLACK = 10.0

# Blocks whose tops differ by less than this are on the same line
_SAME_LINE = 4.0

# A glued block taller than this many label lines has its extra text below the label
_TALL_BLOCK_LINES = 1.5

# Text after a label is a glued value only if it has a word character (not a lone ":")
_WORD_RE = re.compile(r"\w")


@dataclass(frozen=True)
class _Box:
    page: int
    left: float
    top: float
    right: float
    bottom: float

    @property
    def middle(self) -> float:
        return (self.top + self.bottom) / 2


@dataclass
class _Row:
    label: str
    box: _Box
    values: list[tuple[_Box, str]] = field(default_factory=list)


def positioned_blocks(document: dict[str, Any], pages: Iterable[int]) -> list[dict[str, Any]]:
    """
    The text blocks of the given pages, with any table Docling found replaced by its cells.

    :param document: The deserialized Docling JSON.
    :param pages: The page numbers to keep, 1-based.
    :return: Docling text items with bottom-left boxes, in no particular order.
    """
    pages = set(pages)
    heights = {int(no): page["size"]["height"] for no, page in document.get("pages", {}).items()}

    blocks = []
    tables = []
    for table in document.get("tables", []):
        table_box = _box_of(table, heights)
        if table_box is None or table_box.page not in pages:
            continue
        tables.append(table_box)
        for cell in table.get("data", {}).get("table_cells", []):
            box = _box_of({"prov": [{"page_no": table_box.page, "bbox": cell["bbox"]}]}, heights)
            if box is not None:
                blocks.append(_block(cell.get("text", ""), "table_cell", box))

    for text in document.get("texts", []):
        box = _box_of(text, heights)
        if box is not None and box.page in pages and not any(_inside(box, table) for table in tables):
            blocks.append(_block(text.get("text", ""), text.get("label", ""), box))
    return blocks


def table_cells(blocks: Iterable[dict[str, Any]], is_label: LabelMatcher) -> list[tuple[str, list[list[str]]]]:
    """
    Rebuild the rows of a two-column table from positioned Docling blocks.

    - Labels are blocks that start with a known label and sit in the label column (the median left edge).
      Page headers and footers are dropped.
    - A value belongs to the lowest label at or above its middle. Above a page's first label it continues
      the previous page's last row, or is dropped on the first page.
    - Values below the last label run to the end, so callers end the table with a row they ignore.
    - Text glued after a label goes below it when the block is tall. Otherwise it goes to whichever of the
      previous and its own row is empty, to its own row if neither is, and is dropped if both are.
    - A row's values are read column by column, top to bottom.

    :param blocks: Docling text items of the table page(s), e.g. from `positioned_blocks`.
    :param is_label: Matches a known label at the start of a block's text.
    :return: The rows in page order, as the label text and its value as columns of lines.
    """
    placed = [(box, _clean(block["text"])) for block in blocks if (box := _content_box(block)) is not None]
    placed = [(box, text) for box, text in placed if text]

    candidates = {i: match for i, (_, text) in enumerate(placed) if (match := is_label(text))}
    if not candidates:
        return []
    column = statistics.median(placed[i][0].left for i in candidates)
    labels = {i: match for i, match in candidates.items() if abs(placed[i][0].left - column) <= _LABEL_COLUMN_SLACK}

    heights = {i: placed[i][0].top - placed[i][0].bottom for i in labels}
    plain = [heights[i] for i, match in labels.items() if not _WORD_RE.search(placed[i][1][match.end() :])]
    line = statistics.median(plain or heights.values())

    rows: list[_Row] = []
    glued: list[tuple[int, str, bool]] = []
    for i in sorted(labels, key=lambda i: (placed[i][0].page, -placed[i][0].top)):
        box, text = placed[i]
        rows.append(_Row(text[: labels[i].end()].strip(), box))
        fragment = text[labels[i].end() :].strip()
        if _WORD_RE.search(fragment):
            glued.append((len(rows) - 1, fragment, heights[i] > _TALL_BLOCK_LINES * line))

    for i, (box, text) in enumerate(placed):
        row = None if i in labels else _row_of(rows, box)
        if row is not None:
            row.values.append((box, text))

    fragments: dict[int, list[str]] = {}
    for index, fragment, tall in glued:
        target = index if tall else _glued_row(rows, index)
        if target is not None:
            fragments.setdefault(target, []).append(fragment)

    cells = []
    for index, row in enumerate(rows):
        columns = _reading_order(row.values)
        leading = fragments.get(index, [])
        if leading:
            columns = [leading + columns[0], *columns[1:]] if columns else [leading]
        cells.append((row.label, columns))
    return cells


def _content_box(block: dict[str, Any]) -> _Box | None:
    """The position of a non-furniture block, or None if it has none."""
    if block.get("label") in _DOCLING_FURNITURE_LABELS or not block.get("text"):
        return None
    return _box_of(block, {})


def _box_of(item: dict[str, Any], heights: dict[int, float]) -> _Box | None:
    """The first bounding box of a Docling item, flipped to a bottom-left origin if needed."""
    prov = item.get("prov") or []
    if not prov or "bbox" not in prov[0]:
        return None
    page, bbox = prov[0].get("page_no", 0), prov[0]["bbox"]
    t, b = bbox["t"], bbox["b"]
    if bbox.get("coord_origin") == "TOPLEFT":
        if page not in heights:
            return None
        t, b = heights[page] - t, heights[page] - b
    return _Box(page, bbox["l"], t, bbox["r"], b)


def _block(text: str, label: str, box: _Box) -> dict[str, Any]:
    """A Docling-shaped text item at the given bottom-left position."""
    bbox = {"l": box.left, "t": box.top, "r": box.right, "b": box.bottom, "coord_origin": "BOTTOMLEFT"}
    return {"text": text, "label": label, "prov": [{"page_no": box.page, "bbox": bbox}]}


def _inside(box: _Box, outer: _Box) -> bool:
    """Whether a box lies within another on the same page, give or take a point."""
    return (
        box.page == outer.page
        and box.left >= outer.left - 1
        and box.right <= outer.right + 1
        and box.top <= outer.top + 1
        and box.bottom >= outer.bottom - 1
    )


def _row_of(rows: list[_Row], box: _Box) -> _Row | None:
    """
    The row of the lowest label on the value's page at or above its middle; above a page's first label,
    the last row of an earlier page.
    """
    owner = None
    for row in rows:
        if row.box.page < box.page or (row.box.page == box.page and row.box.top >= box.middle):
            owner = row
    return owner


def _glued_row(rows: list[_Row], index: int) -> int | None:
    """
    Where a one-line fragment glued to label `index` goes: the empty one of the previous and its own row,
    its own if neither is empty, None if both are.
    """
    empty = [i for i in (index - 1, index) if i >= 0 and not rows[i].values]
    if len(empty) == 2:
        return None
    return empty[0] if empty else index


def _reading_order(values: list[tuple[_Box, str]]) -> list[list[str]]:
    """A row's values as columns of lines, top to bottom, each line's blocks joined left to right."""
    # Blocks whose horizontal extents overlap, even through a third block, share a column.
    columns: list[list[tuple[_Box, str]]] = []
    right = float("-inf")
    for value in sorted(values, key=lambda value: value[0].left):
        if columns and value[0].left < right:
            columns[-1].append(value)
            right = max(right, value[0].right)
        else:
            columns.append([value])
            right = value[0].right

    ordered = []
    for column in columns:
        lines: list[list[tuple[_Box, str]]] = []
        for value in sorted(column, key=lambda value: (value[0].page, -value[0].top)):
            first = lines[-1][0][0] if lines else None
            if first is not None and first.page == value[0].page and first.top - value[0].top < _SAME_LINE:
                lines[-1].append(value)
            else:
                lines.append([value])
        ordered.append([" ".join(text for _, text in sorted(line, key=lambda value: value[0].left)) for line in lines])
    return ordered

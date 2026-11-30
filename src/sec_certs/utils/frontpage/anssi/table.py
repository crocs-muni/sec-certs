"""
The "label | value" summary table of ANSSI reports, on page 3, 4 or 5 and sometimes spilling onto the next.

It gives the developer, sponsor, evaluation facility, CC version, evaluation level and protection profiles.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any, NamedTuple, TypeVar

from sec_certs import constants
from sec_certs.utils.frontpage.anssi.organizations import organizations
from sec_certs.utils.frontpage.base import _clean, _page_lines
from sec_certs.utils.frontpage.docling_layout import positioned_blocks, table_cells

_LAST_TABLE_PAGE = 6
_TABLE_PAGES = range(2, _LAST_TABLE_PAGE + 1)
# Row kinds that are not fields
_REFERENCE = "reference"
_END = "end"
_IGNORED = "ignored"
# Label spellings per row kind, without accents
_LABEL_SPELLINGS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        _REFERENCE,
        (
            "Reference du rapport de certification",
            "Certification report reference",
            "Reference of the certification report",
        ),
    ),
    (
        _IGNORED,
        (
            "Nom du produit",
            "Nom des produits",
            "Nom et version du produit",
            "Product name",
            "TOE name",
            "Reference/version du produit",
            "Reference/version des produits",
            "Version du produit",
            "Product reference/version",
            "Reference/product version",
            "Product reference, version",
            "Product reference",
            "Type de produit",
            "Type of product",
            "Reference du rapport d'evaluation",
            "Evaluation report reference",
            "Fonctionnalite de securite du produit",
            "Product's security features",
            "Resume des menaces",
            "Threat summary",
            "Threats summary",
            "Conformity with packages",
            "Exigences de configuration du produit",
            "Product configuration requirements",
            "Hypotheses liees a l'environnement d'exploitation",
            "Operating environment assumptions",
            "Marque EUCC",
            "EUCC Mark",
        ),
    ),
    (
        constants.TAG_REFERENCED_PROTECTION_PROFILES,
        (
            "Conformite a un profil de protection",
            "Conformity with a protection profile",
            "Compliance with a protection profile",
            "Protection profile conformity",
        ),
    ),
    (
        constants.TAG_CC_VERSION,
        (
            "Criteres d'evaluation et version",
            "Critere d'evaluation et version",
            "Evaluation criteria and version",
            "Evaluation criterion and version",
        ),
    ),
    (constants.TAG_CC_SECURITY_LEVEL, ("Niveau d'evaluation", "Evaluation level")),
    (
        constants.TAG_DEVELOPER,
        ("Developpeur(s)", "Developpeurs", "Developpeur", "Developer(s)", "Developers", "Developer"),
    ),
    (
        constants.TAG_SPONSOR,
        ("Commanditaire", "Request made by", "Sponsors", "Sponsor"),
    ),
    (
        constants.TAG_EVAL_FACILITY,
        (
            "Centre d'evaluation (CESTI)",
            "Centre d'evaluation",
            "Evaluation facility",
            "Evaluation centre",
            "Evaluation center (ITSEF)",
        ),
    ),
    (
        _END,
        (
            "Accords de reconnaissance applicables",
            "Applicable recognition agreements",
            "Recognition arrangements",
        ),
    ),
)
_ORGANIZATION_KINDS = frozenset({constants.TAG_DEVELOPER, constants.TAG_SPONSOR, constants.TAG_EVAL_FACILITY})

# Strip accents and curly apostrophes one character for one, so that match offsets still fit
_FOLD = str.maketrans(
    "àâäáéèêëíîïóôöúùûüçÀÂÄÁÉÈÊËÍÎÏÓÔÖÚÙÛÜÇ’‘ʼ´` ",
    "aaaaeeeeiiiooouuuucAAAAEEEEIIIOOOUUUUC" + "'" * 5 + " ",
)


def _spellings_pattern(spellings: tuple[str, ...]) -> str:
    """An alternation of label spellings, longest first, with any whitespace between words."""
    ordered = sorted(spellings, key=len, reverse=True)
    # OCR can double an apostrophe ("Niveau d’‘évaluation")
    return "|".join(r"\s+".join(map(re.escape, spelling.split())).replace("'", "'+") for spelling in ordered)


_ANY_LABEL = f"(?:{_spellings_pattern(tuple(spelling for _, spellings in _LABEL_SPELLINGS for spelling in spellings))})"
# A label, or a bilingual one ("Développeur / Developer")
_LABEL_RE = re.compile(rf"{_ANY_LABEL}(?:\s*/\s*{_ANY_LABEL})?(?!\w)\s*:?", re.IGNORECASE)
# A label inside a value, except the PP cell's "avec conformité aux packages :"
_EMBEDDED_LABEL_RE = re.compile(rf"(?<!avec ){_ANY_LABEL}(?:\s*/\s*{_ANY_LABEL})?(?!\w)\s*:?", re.IGNORECASE)
_KIND_RES = tuple(
    (kind, re.compile(rf"(?:{_spellings_pattern(spellings)})(?!\w)", re.IGNORECASE))
    for kind, spellings in _LABEL_SPELLINGS
)

# Page numbers: "Page 3 sur 23", "P a g e 3 s u r 1 3", "Page 3 out 16"
_PAGE_NUMBER_RE = re.compile(
    r"P\s?a\s?g\s?e\s+(?P<number>\d(?:\s?\d)*)\s*(?:s\s?u\s?r|o\s?u\s?t|o\s?f|/)\s*\d", re.IGNORECASE
)
_STAMP_RE = re.compile(r"^(?:ANSSI-CC-CER-F-\S*|Docusign Envelope ID\b.*)$", re.IGNORECASE)
# Spaced-out header text: six or more one-character tokens
_SPACED_OUT_RE = re.compile(r"(?:(?<=\s)|^)\S(?:\s{1,3}\S(?!\S)){5,}")
_RUNNING_HEADER_LINES = 8
# The report title in a running header
_RUNNING_TITLE_RE = re.compile(r"\b(?:Rapport de (?:certification|maintenance)|Certification report)\b", re.IGNORECASE)
# Quotes that Docling writes as glyph names ("guillemetleft")
_GLYPHS = {"guillemetleft": "«", "guillemetright": "»"}
_GLYPH_NAME_RE = re.compile("|".join(_GLYPHS))

# Recognition agreement names that Docling glues onto a value or label
_RECOGNITION_TAIL_RE = re.compile(r"(?:^|\s+)(?:SOG-IS|CCRA)(?:\s+(?:SOG-IS|CCRA))*$")
_SEVERAL_DEVELOPERS_RE = re.compile(r"(?:Developpeurs|Developers)\b", re.IGNORECASE)
# A cell that says the row does not apply ("Néant", "N/A")
_NOT_APPLICABLE_RE = re.compile(r"^(?:N[ée]ant|Aucune?|Sans objet|None|N/A|Not applicable)\.?$", re.IGNORECASE)
_CRITERIA_VERSION_RE = re.compile(r"(?:criteres\s+communs|common\s+criteria)\s+version", re.IGNORECASE)
_LEVEL_RE = re.compile(r"\bEAL\s*\d", re.IGNORECASE)

_Item = TypeVar("_Item")


class _Cell(NamedTuple):
    """A table row: the kind of its label and its value as columns of lines."""

    kind: str
    columns: list[list[str]]


def _fold(text: str) -> str:
    return text.translate(_FOLD)


def _label_at_start(text: str) -> re.Match[str] | None:
    return _LABEL_RE.match(_fold(text))


def _kind_at_start(text: str) -> str | None:
    """The row kind of the label that opens `text` (the longest spelling wins), or None."""
    folded = _fold(text)
    matches = [(match.end(), kind) for kind, kind_re in _KIND_RES if (match := kind_re.match(folded))]
    return max(matches, key=lambda match: match[0])[1] if matches else None


def _line_kind(line: str) -> str | None:
    """The row kind of a line that is only a label, or None."""
    return _kind_at_start(line) if _LABEL_RE.fullmatch(_fold(line)) else None


def _without_spaced_out_text(text: str) -> str:
    return re.sub(r"\s{2,}", " ", _SPACED_OUT_RE.sub(" ", text)).strip()


def _is_furniture(line: str) -> bool:
    """A page number, a stamp or a line of spaced-out header text."""
    return bool(_PAGE_NUMBER_RE.search(line) or _STAMP_RE.match(line)) or not _without_spaced_out_text(line)


def _without_running_header(lines: list[str]) -> list[str]:
    """A page's lines below its running header (a title or page number line above the first label)."""
    top = -1
    for idx, line in enumerate(lines[:_RUNNING_HEADER_LINES]):
        if _line_kind(line):
            break
        if _PAGE_NUMBER_RE.search(line) or _RUNNING_TITLE_RE.search(line):
            top = idx
    return lines[top + 1 :]


def _text_pages(text_with_newlines: str) -> dict[int, list[str]]:
    """
    The lines of pages 1-6 of a pdftotext rendering, by page number.

    OCR'd scans have no form feeds, so there a page ends at its "Page n sur m" line.
    """
    pages: dict[int, list[str]] = {}
    if "\f" in text_with_newlines:
        pages = {page_no: _page_lines(text_with_newlines, page_no) for page_no in range(1, _LAST_TABLE_PAGE + 1)}
    else:
        chunk: list[str] = []
        for line in _page_lines(text_with_newlines, 1):
            chunk.append(line)
            page_number = _PAGE_NUMBER_RE.search(line)
            if page_number:
                number = int(page_number.group("number").replace(" ", ""))
                if number > _LAST_TABLE_PAGE:
                    break
                pages[number] = pages.get(number, []) + chunk
                chunk = []
    return pages


def _table_pages(page_items: Callable[[int], list[_Item]], kind_of: Callable[[_Item], str | None]) -> list[_Item]:
    """
    The lines or blocks of the table's pages: the first of pages 2-6 with the reference row, then each next
    page with labels until the recognition agreements row.
    """
    for page_no in _TABLE_PAGES:
        items = page_items(page_no)
        kinds = [label_kind for item in items if (label_kind := kind_of(item))]
        if _REFERENCE not in kinds or len(kinds) < 2:
            continue
        for next_no in range(page_no + 1, _LAST_TABLE_PAGE + 1):
            if _END in kinds:
                break
            next_items = page_items(next_no)
            next_kinds = [label_kind for item in next_items if (label_kind := kind_of(item))]
            if not next_kinds:
                break
            items += next_items
            kinds += next_kinds
        return items
    return []


def _from_reference_to_end(cells: list[_Cell]) -> list[_Cell]:
    """The cells from the reference row up to the recognition agreements row."""
    kinds = [cell.kind for cell in cells]
    start = kinds.index(_REFERENCE) if _REFERENCE in kinds else 0
    end = kinds.index(_END, start) if _END in kinds[start:] else len(cells)
    return cells[start:end]


def _page_body(lines: list[str]) -> list[str]:
    """A pdftotext page's lines without its running header and furniture."""
    return [line for line in _without_running_header(lines) if not _is_furniture(line)]


def _text_cells(text_with_newlines: str) -> list[_Cell]:
    """
    The table's cells in a pdftotext rendering, each a label line and the lines below it.

    OCR mixes side-by-side developers line by line, so their row is ignored.
    """
    pages = _text_pages(text_with_newlines)
    ocr = "\f" not in text_with_newlines
    cells: list[_Cell] = []
    for line in _table_pages(lambda page_no: _page_body(pages.get(page_no, [])), _line_kind):
        kind = _line_kind(line)
        if not kind:
            if cells:
                cells[-1].columns[0].append(line)
            continue
        if ocr and _SEVERAL_DEVELOPERS_RE.match(_fold(line)):
            kind = _IGNORED
        cells.append(_Cell(kind, [[]]))
    return _from_reference_to_end(cells)


def _structured_cells(document: dict[str, Any]) -> list[_Cell]:
    """The table's cells in a Docling document, rebuilt from block positions."""
    blocks = _table_pages(lambda page_no: _table_blocks(document, page_no), lambda block: _kind_at_start(block["text"]))
    cells = [
        _Cell(_kind_at_start(label) or _IGNORED, columns) for label, columns in table_cells(blocks, _label_at_start)
    ]
    return _from_reference_to_end(cells)


def _table_blocks(document: dict[str, Any], page_no: int) -> list[dict[str, Any]]:
    """The positioned blocks of a page, without page numbers and stamps."""
    blocks = []
    for block in positioned_blocks(document, [page_no]):
        text = _clean(block["text"])
        if _PAGE_NUMBER_RE.search(text) or _STAMP_RE.match(text):
            continue
        text = _without_spaced_out_text(_GLYPH_NAME_RE.sub(lambda match: _GLYPHS[match.group()], text))
        if text:
            blocks.append({**block, "text": text})
    return blocks


def _cell_lines(column: list[str]) -> list[str]:
    """
    A column's lines up to the next row's label, without glued recognition agreements. A label at a line's
    end was glued after this value, so the text before it is kept.
    """
    lines = []
    for line in column:
        label = _EMBEDDED_LABEL_RE.search(_fold(line))
        if label and label.end() < len(line.rstrip()):
            break
        value = _RECOGNITION_TAIL_RE.sub("", line[: label.start()] if label else line).strip()
        if value:
            lines.append(value)
        if label:
            break
    return lines


def _cell_value(cell: _Cell) -> str | None:
    """A cell's value (organisations joined by commas), or None when empty or implausible."""
    columns = [lines for column in cell.columns if (lines := _cell_lines(column))]
    if cell.kind in _ORGANIZATION_KINDS:
        value = ", ".join(name for column in columns for name in organizations(column) if name)
    else:
        value = _clean(" ".join(line for column in columns for line in column))
    if not value or _NOT_APPLICABLE_RE.match(value):
        return None
    # Docling can merge the version and level cells
    if cell.kind == constants.TAG_CC_SECURITY_LEVEL and (
        not _LEVEL_RE.search(value) or _CRITERIA_VERSION_RE.search(_fold(value))
    ):
        return None
    return value


def _fields(cells: list[_Cell]) -> dict[str, str]:
    """The value of the first cell of each kept kind."""
    fields: dict[str, str] = {}
    for cell in cells:
        if cell.kind in (_IGNORED, _REFERENCE) or cell.kind in fields:
            continue
        value = _cell_value(cell)
        if value:
            fields[cell.kind] = value
    return fields


def table_fields_text(text_with_newlines: str) -> dict[str, str]:
    """The summary table's fields in a pdftotext rendering, empty without a table."""
    return _fields(_text_cells(text_with_newlines))


def table_fields_structured(document: dict[str, Any]) -> dict[str, str]:
    """The summary table's fields in a serialized Docling document, empty without a table."""
    return _fields(_structured_cells(document))

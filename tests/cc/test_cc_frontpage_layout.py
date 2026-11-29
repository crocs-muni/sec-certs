import json
import re
from collections.abc import Generator
from importlib.resources import as_file, files
from pathlib import Path
from typing import Any

import pytest
import tests.data.cc.frontpage

from sec_certs.utils.frontpage.base import _page_lines, _page_one_blocks, _page_one_lines
from sec_certs.utils.frontpage.docling_layout import LabelMatcher, positioned_blocks, table_cells

_LABEL_RE = re.compile(r"Name|Version|Developers?|Sponsor|Lab|Agreements")


def _block(
    text: str, left: float, top: float, *, page: int = 1, height: float = 10, width: float = 100, label: str = "text"
) -> dict[str, Any]:
    bbox = {"l": left, "t": top, "r": left + width, "b": top - height, "coord_origin": "BOTTOMLEFT"}
    return {"text": text, "label": label, "prov": [{"page_no": page, "bbox": bbox}]}


def table_rows(blocks: list[dict[str, Any]], is_label: LabelMatcher) -> list[tuple[str, str]]:
    """The rows of `table_cells`, each value's columns and lines joined with spaces."""
    return [
        (label, " ".join(" ".join(column) for column in columns)) for label, columns in table_cells(blocks, is_label)
    ]


def _rows(blocks: list[dict[str, Any]]) -> dict[str, str]:
    return dict(table_rows(blocks, _LABEL_RE.match))


def test_values_go_to_the_label_above_them():
    blocks = [
        _block("ACME Corp", 200, 685),
        _block("Name", 60, 730),
        _block("Lab", 60, 640),
        _block("Widget", 200, 715),
        _block("Developer", 60, 700),
        _block("1 Main Street", 200, 671),
        _block("Testing Lab", 200, 625),
    ]
    assert table_rows(blocks, _LABEL_RE.match) == [
        ("Name", "Widget"),
        ("Developer", "ACME Corp 1 Main Street"),
        ("Lab", "Testing Lab"),
    ]


def test_value_centred_on_its_label_belongs_to_it():
    blocks = [
        _block("Name", 60, 600),
        _block("Widget", 200, 585),
        _block("Developer", 60, 500),
        _block("ACME Corp 1 Main Street Springfield", 200, 525, height=50),
    ]
    assert _rows(blocks) == {"Name": "Widget", "Developer": "ACME Corp 1 Main Street Springfield"}


def test_glued_text_fills_the_empty_previous_row():
    blocks = [
        _block("Version", 60, 670),
        _block("Developer 10.257", 60, 640),
        _block("ACME Corp", 200, 625),
    ]
    assert _rows(blocks) == {"Version": "10.257", "Developer": "ACME Corp"}


def test_glued_text_fills_its_own_empty_row():
    blocks = [
        _block("Version", 60, 670),
        _block("10.257", 200, 655),
        _block("Developer ACME Corp", 60, 640),
    ]
    assert _rows(blocks) == {"Version": "10.257", "Developer": "ACME Corp"}


def test_glued_text_opens_its_own_row_when_both_rows_have_values():
    blocks = [
        _block("Developer", 60, 500),
        _block("ACME Corp", 200, 485),
        _block("Lab Testing Lab", 60, 445),
        _block("1 Lab Street", 200, 430),
    ]
    assert table_cells(blocks, _LABEL_RE.match) == [
        ("Developer", [["ACME Corp"]]),
        ("Lab", [["Testing Lab", "1 Lab Street"]]),
    ]


def test_glued_text_is_dropped_when_both_rows_are_empty():
    blocks = [_block("Developer", 60, 500), _block("Sponsor ACME Corp", 60, 445)]
    assert _rows(blocks) == {"Developer": "", "Sponsor": ""}


def test_side_by_side_columns_are_kept_apart():
    blocks = [
        _block("Developers", 60, 400),
        _block("ACME Corp", 105, 385, width=120),
        _block("1 Main Street", 105, 372, width=120),
        _block("Beta GmbH", 305, 385, width=120),
    ]
    assert table_cells(blocks, _LABEL_RE.match) == [("Developers", [["ACME Corp", "1 Main Street"], ["Beta GmbH"]])]


def test_tall_glued_block_keeps_its_text_in_its_own_row():
    blocks = [
        _block("Developer", 60, 500),
        _block("ACME Corp", 200, 485),
        _block("Sponsor ACME Corp 1 Main Street", 60, 445, height=40),
        _block("Lab", 60, 390),
        _block("Testing Lab", 200, 375),
    ]
    assert _rows(blocks) == {"Developer": "ACME Corp", "Sponsor": "ACME Corp 1 Main Street", "Lab": "Testing Lab"}


def test_table_continues_on_the_next_page():
    blocks = [
        _block("Name", 60, 200, page=3),
        _block("Widget", 200, 185, page=3),
        _block("Developer", 60, 150, page=3),
        _block("ACME Corp", 200, 135, page=3),
        _block("Rapport de certification", 60, 780, page=4, label="page_header"),
        _block("Sponsor", 60, 730, page=4),
        _block("ACME Corp", 200, 715, page=4),
    ]
    assert table_rows(blocks, _LABEL_RE.match) == [
        ("Name", "Widget"),
        ("Developer", "ACME Corp"),
        ("Sponsor", "ACME Corp"),
    ]


def test_cell_spilling_onto_the_next_page_continues_its_row():
    blocks = [
        _block("Name", 60, 200, page=3),
        _block("Widget", 200, 185, page=3),
        _block("Developer", 60, 150, page=3),
        _block("ACME Corp", 200, 135, page=3),
        _block("1 Main Street", 200, 760, page=4),
        _block("Sponsor", 60, 730, page=4),
        _block("ACME Corp", 200, 715, page=4),
    ]
    assert _rows(blocks) == {"Name": "Widget", "Developer": "ACME Corp 1 Main Street", "Sponsor": "ACME Corp"}


def test_furniture_is_dropped():
    blocks = [
        _block("Name", 60, 730),
        _block("Widget", 200, 715),
        _block("Lab", 60, 700),
        _block("Testing Lab", 200, 685),
        _block("Name of the report", 60, 70, label="page_footer"),
        _block("Page 3 of 12", 450, 70, label="page_footer"),
    ]
    assert _rows(blocks) == {"Name": "Widget", "Lab": "Testing Lab"}


def test_side_by_side_values_are_read_column_by_column():
    blocks = [
        _block("Developers", 60, 400),
        _block("Inside Secure", 370, 387, width=95),
        _block("ACME Corp 1 Main Street", 105, 384, width=160, height=40),
        _block("Maxwell Building, Glasgow", 305, 367, width=225),
    ]
    assert _rows(blocks) == {"Developers": "ACME Corp 1 Main Street Inside Secure Maxwell Building, Glasgow"}


def test_label_outside_the_label_column_is_a_value():
    blocks = [
        _block("Name", 60, 730),
        _block("Version 2 of the widget", 200, 715),
        _block("Lab", 60, 700),
    ]
    assert _rows(blocks) == {"Name": "Version 2 of the widget", "Lab": ""}


def test_positioned_blocks_replace_text_inside_a_table_with_its_cells():
    cell = {"l": 71, "t": 88, "r": 378, "b": 150, "coord_origin": "TOPLEFT"}
    document = {
        "pages": {"4": {"size": {"width": 595, "height": 842}}},
        "tables": [
            {
                "prov": [{"page_no": 4, "bbox": {"l": 66, "t": 760, "r": 540, "b": 528, "coord_origin": "BOTTOMLEFT"}}],
                "data": {"table_cells": [{"text": "Sponsor ACME Corp", "bbox": cell}]},
            }
        ],
        "texts": [
            _block("ACME Corp", 200, 740, page=4),
            _block("Outside", 200, 300, page=4),
            _block("Other page", 200, 300, page=5),
        ],
    }
    blocks = positioned_blocks(document, [4])
    assert [(block["text"], block["prov"][0]["bbox"]["t"]) for block in blocks] == [
        ("Sponsor ACME Corp", 754),
        ("Outside", 300),
    ]


# Labels of the page-3 table, keyed by the row they open.
_ANSSI_LABEL_RE = re.compile(
    r"(?P<cert_id>Référence du rapport de certification)|(?P<name>Nom du produit)"
    r"|(?P<version>Référence/version du produit)|(?P<pp>Conformité à un profil de protection)"
    r"|(?P<packages>avec conformité aux packages\s*:?)|(?P<cc_version>Critères? d.évaluation et version)"
    r"|(?P<level>Niveau d.évaluation)|(?P<developer>Développeurs?)|(?P<sponsor>Commanditaire)"
    r"|(?P<lab>Centre d.évaluation)|(?P<agreements>Accords de reconnaissance applicables)"
)

_COMPARED_ROWS = ("pp", "cc_version", "level", "developer", "sponsor", "lab")

_TYPOGRAPHY = str.maketrans({"’": "'", "“": "'", "”": "'", "–": "-"})


def _normalized(value: str) -> str:
    return " ".join(value.translate(_TYPOGRAPHY).split())


def _pdftotext_rows(text: str) -> dict[str, str]:
    """The page-3 rows as pdftotext lays them out: every line up to the next label line."""
    rows: dict[str, list[str]] = {}
    current = None
    for line in text.split("\f")[2].splitlines():
        match = _ANSSI_LABEL_RE.fullmatch(line.strip())
        if match:
            current = rows.setdefault(match.lastgroup or "", [])
        elif current is not None and line.strip():
            current.append(line)
    return {tag: _normalized(" ".join(lines)) for tag, lines in rows.items()}


@pytest.fixture(scope="module")
def frontpage_dir() -> Generator[Path, None, None]:
    with as_file(files(tests.data.cc.frontpage)) as path:
        yield path


@pytest.mark.parametrize("name", ["anssi_report_2012_fr", "anssi_report_2024_fr"])
def test_anssi_table_matches_pdftotext(frontpage_dir: Path, name: str):
    document = json.loads((frontpage_dir / "docling" / f"{name}.json").read_text(encoding="utf-8"))
    reference = _pdftotext_rows((frontpage_dir / "pdftotext" / f"{name}.txt").read_text(encoding="utf-8"))

    rows = {}
    for label, value in table_rows(positioned_blocks(document, [3]), _ANSSI_LABEL_RE.match):
        match = _ANSSI_LABEL_RE.fullmatch(label)
        assert match is not None
        # A recognition agreement glued to a label's line ("Commanditaire SOG-IS") opens that label's row
        rows[match.lastgroup] = _normalized(value.removeprefix("SOG-IS "))

    assert {tag: rows.get(tag) for tag in _COMPARED_ROWS} == {tag: reference[tag] for tag in _COMPARED_ROWS}


def test_anssi_2024_glued_rows(frontpage_dir: Path):
    document = json.loads((frontpage_dir / "docling" / "anssi_report_2024_fr.json").read_text(encoding="utf-8"))
    rows = dict(table_rows(positioned_blocks(document, [3]), _ANSSI_LABEL_RE.match))

    # "Conformité à un profil de protection TPM Firmware 10.257" carries the previous row's value.
    assert rows["Référence/version du produit"] == "TPM Firmware 10.257"
    # "Commanditaire SOG-IS" carries a recognition agreement on the label's line: it opens the sponsor's row,
    # and the ANSSI parser drops it from there.
    assert rows["Commanditaire"].startswith("SOG-IS ")


# Page access in base.py, for parsers that read a page past the first.
_PAGES_TEXT = "Cover\n\n  Title  \n\fSecond page\n\f\n \n\fFourth\nlast line\n"


@pytest.mark.parametrize(
    ("page_no", "lines"),
    [
        (1, ["Cover", "Title"]),
        (2, ["Second page"]),
        (3, []),
        (4, ["Fourth", "last line"]),
        (5, []),
        (0, []),
    ],
)
def test_page_lines(page_no: int, lines: list[str]):
    assert _page_lines(_PAGES_TEXT, page_no) == lines


def test_page_one_lines_is_page_lines_of_page_one():
    assert _page_one_lines(_PAGES_TEXT) == _page_lines(_PAGES_TEXT, 1)
    assert _page_one_lines("") == []


def test_page_one_blocks():
    document = {
        "texts": [
            _block("Cover", 60, 700),
            {"text": "No page", "label": "text"},
            _block("Header", 60, 800, label="page_header"),
            _block("", 60, 600),
            _block("Summary", 60, 700, page=3),
        ]
    }
    assert _page_one_blocks(document) == ["Cover", "No page"]

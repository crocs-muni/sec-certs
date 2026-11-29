from __future__ import annotations

import re
from typing import Any

from sec_certs import constants
from sec_certs.utils.frontpage.anssi.table import table_fields_structured, table_fields_text
from sec_certs.utils.frontpage.base import (
    FrontpageParser,
    _clean_blocks,
    _clean_identity,
    _page_one_blocks,
    _page_one_lines,
)

_MONTHS = (
    "janvier|f[ée]vrier|mars|avril|mai|juin|juillet|ao[ûu]t|septembre|octobre|novembre|d[ée]cembre"
    "|January|February|March|April|May|June|July|August|September|October|November|December"
)
_MONTH_YEAR_RE = re.compile(rf"^(?:{_MONTHS})\s+\d{{4}}$", re.IGNORECASE)
_DATE_LINE_RE = re.compile(r"^(?:Paris\b|Fait\s+(?:le|[àa]\s+Paris)\b)[\s,]*(?P<rest>.*)$", re.IGNORECASE)
_DATE_RE = re.compile(rf"(?P<date>(?:\d|\b(?:{_MONTHS})\b).*?\d{{4}})\b", re.IGNORECASE)
_SUPERSCRIPT_RE = re.compile(r"(?<=\d)\s+(?=(?:er|st|nd|rd|th)\b)")
_YEAR_RE = re.compile(r"\d{4}")
_STAMP_DATE_RE = re.compile(r"^(?P<date>\d{1,2}/\d{1,2}/\d{4})\s*\|")

_SIGNATURE_MARK_RE = re.compile(r"\[\s*O\s*R\s*I\s*G\s*I\s*N\s*A\s*L\s*S\s*I\s*G\s*N\s*[EÉ]\s*\]", re.IGNORECASE)
_SIGNER_TITLE_RE = re.compile(r"^(?:Le|La|The|Pour le)\s+(?:directeur|directrice|director)\b", re.IGNORECASE)
# A signer's name glued after the title ("… d'information Vincent STRUBEL")
_NAME_AFTER_TITLE_RE = re.compile(r"(?<=\binformation)\s+(?=[A-ZÀ-Þ])")
_SIGNED_RE = re.compile(r"^Sign[ée]\s*:\s*(?P<name>[^,]+)")
_RANK_RE = re.compile(
    r"^(?:Contre-amiral|Vice-amiral|Amiral|Capitaine de (?:vaisseau|frégate)|Général(?: de (?:brigade|division))?"
    r"|Colonel|Ingénieur général(?: de l.armement)?)\s+",
    re.IGNORECASE,
)

_REISSUE_NOTE_RE = re.compile(r"^(?:Annule et remplace|Cancel and replace)\b", re.IGNORECASE)
# A re-issue note's next line: a lowercase word, or the old id and date ("ANSSI-CC-2018/37 du 12 juin")
_NOTE_CONTINUATION_RE = re.compile(r"^(?:[^\W\d_A-ZÀ-Þ]+\b|\S+\s+du\s+\d)")
_REFERENCE_CERTIFICATE_RE = re.compile(r"^(?:Certificat de r[ée]f[ée]rence|Reference certificate)\b", re.IGNORECASE)
_COVER_STAMP_RE = re.compile(r"^(?:Courtesy translation\b|Docusign Envelope ID\b)", re.IGNORECASE)
# The agency header, the report titles and the ANSSI logo as OCR reads it ("5 1 b o", "ecf")
_BOILERPLATE_RE = re.compile(
    r"^(?:P\s?R\s?E\s?M\s?I\s?E\s?R\s+M|Secr[ée]tariat g[ée]n[ée]ral|Secretariat General|Service central"
    r"|Agence nationale|Direction centrale|Central Directorate|Sch[ée]ma fran[çc]ais|et de la s[ée]curit[ée] nationale"
    r"|d[ée]fense$|des syst[èe]mes d|de la s[ée]curit[ée] des (?:syst|techno)|d.[ée]valuation et de certification"
    r"|5 1 b o|ecf\b"
    r"|(?:Rapport de (?:certification|maintenance)|Certification report|Maintenance report)"
    r"(?:\s*/\s*Certification report)?$)",
    re.IGNORECASE,
)

_ID_SUFFIX_RE = re.compile(r"^[MSR]\d+\b")
# A maintenance suffix split off ("2010/01- M03") or glued on ("2010/01M03")
_BROKEN_ID_SUFFIX_RE = re.compile(r"(?:(?<=/\d\d)|(?<=/\d\d\d))(?:-\s*)?(?=[MSR]\d{2}\b)")
# OCR'd scans have no form feed, so page one ends at page two's warning
_PAGE_TWO_RE = re.compile(r"^(?:Avertissement|Warning)\b", re.IGNORECASE)


def _first_match(pattern: re.Pattern[str], lines: list[str]) -> re.Match[str] | None:
    """The match of the first line that the pattern matches."""
    return next((match for match in map(pattern.match, lines) if match), None)


def _unglued_lines(blocks: list[str]) -> list[str]:
    """Split off the glued signature mark and signer's name, and rejoin superscripts."""
    lines = []
    for block in blocks:
        block = _SUPERSCRIPT_RE.sub("", block)
        mark = _SIGNATURE_MARK_RE.search(block)
        parts = [block] if mark is None else [block[: mark.start()], mark.group(), block[mark.end() :]]
        for part in map(str.strip, parts):
            if _SIGNER_TITLE_RE.match(part):
                lines += _NAME_AFTER_TITLE_RE.split(part, maxsplit=1)
            elif part:
                lines.append(part)
    return lines


def _is_nested(match: re.Match[str], matches: list[re.Match[str]]) -> bool:
    """Whether another, longer match spans this one."""
    return any(
        other.start() <= match.start() and match.end() <= other.end() and other.span() != match.span()
        for other in matches
    )


def _anssi_and_eucc_ids(ids: list[str]) -> tuple[str | None, str | None]:
    """The first ANSSI or DCSSI id and the first EUCC id."""
    anssi_id = next((cert_id for cert_id in ids if not cert_id.startswith("EUCC")), None)
    eucc_id = next((cert_id for cert_id in ids if cert_id.startswith("EUCC")), None)
    return anssi_id, eucc_id


def _is_signature_mark(line: str) -> bool:
    """Whether the line is exactly the [ORIGINAL SIGNÉ] mark."""
    return _SIGNATURE_MARK_RE.fullmatch(line) is not None


def _is_closing(line: str) -> bool:
    """Whether the line starts the closing (date, signer title, signature mark or stamp)."""
    return (
        _DATE_LINE_RE.match(line) is not None
        or _SIGNER_TITLE_RE.match(line) is not None
        or _COVER_STAMP_RE.match(line) is not None
        or _is_signature_mark(line)
    )


def _ends_product(line: str) -> bool:
    """Whether the line ends the product (closing, month-year date or reference certificate)."""
    return (
        _is_closing(line) or _MONTH_YEAR_RE.match(line) is not None or _REFERENCE_CERTIFICATE_RE.match(line) is not None
    )


def _product(lines: list[str]) -> str:
    """The lines up to the closing, without boilerplate and a re-issue note above the product."""
    values: list[str] = []
    in_note = False
    for line in lines:
        starts_note = _REISSUE_NOTE_RE.match(line) is not None
        if _ends_product(line) or (values and starts_note):
            break
        in_note = starts_note or (in_note and _NOTE_CONTINUATION_RE.match(line) is not None)
        if not in_note and not _BOILERPLATE_RE.match(line):
            values.append(line)
    return _clean_identity(_joined_product(values))


def _joined_product(values: list[str]) -> str:
    """Join the product lines, without a space after a slash ("S3D264E/" + "S3D232E")."""
    product = ""
    for value in values:
        product += value if not product or product.endswith("/") else f" {value}"
    return product


def _date_from(date_text: str, next_lines: list[str]) -> str | None:
    """The date after "Paris, le", with the next line when pdftotext split it."""
    text = date_text
    for line in next_lines:
        if _YEAR_RE.search(text) or _is_closing(line) or _BOILERPLATE_RE.match(line):
            break
        text += f" {line}"
    date = _DATE_RE.search(text)
    return date.group("date").strip(" ,") if date else None


def _report_date(lines: list[str]) -> str | None:
    """The date from the "Paris, le" line, else the month-year line, else the DocuSign stamp."""
    for idx, line in enumerate(lines):
        date_line = _DATE_LINE_RE.match(line)
        date = date_line and _date_from(date_line.group("rest"), lines[idx + 1 : idx + 3])
        if date:
            return date
    month_year = _first_match(_MONTH_YEAR_RE, lines)
    if month_year:
        return month_year.group()
    stamp = _first_match(_STAMP_DATE_RE, lines)
    return stamp.group("date") if stamp else None


def _despaced(line: str) -> str:
    """Remove the spaces between the characters of a name ("P A I L L O U X")."""
    tokens = line.split()
    if not any(len(token) == 1 for token in tokens):
        return line
    words: list[str] = []
    previous = ""
    for token in tokens:
        fragment = len(token) == 1 or len(previous) == 1
        fragment |= previous.isupper() and token.isupper() and min(len(previous), len(token)) <= 2
        starts_word = bool(previous) and previous[-1].islower() and token[0].isupper()
        if words and fragment and not starts_word:
            words[-1] += token
        else:
            words.append(token)
        previous = token
    return " ".join(words)


def _name_in(line: str) -> str | None:
    """The name on the line without a military rank, or None."""
    if _BOILERPLATE_RE.match(line) or _SIGNER_TITLE_RE.match(line):
        return None
    name = _RANK_RE.sub("", _despaced(line))
    return name if _is_full_name(name) else None


def _is_full_name(name: str) -> bool:
    """Whether the text is two to four capitalised words without digits."""
    words = name.split()
    return 2 <= len(words) <= 4 and all(word[0].isupper() and not any(c.isdigit() for c in word) for word in words)


def _signer(lines: list[str]) -> str | None:
    """The name in "Signé : X", else above the signature mark, below it, then up to the signer's title."""
    signed = _first_match(_SIGNED_RE, lines)
    if signed:
        return _name_in(signed.group("name"))
    mark = next((idx for idx, line in enumerate(lines) if _is_signature_mark(line)), None)
    if mark is None:
        return None
    title = next((idx for idx in range(mark - 1, -1, -1) if _SIGNER_TITLE_RE.match(lines[idx])), mark - 1)
    candidates = [mark - 1, mark + 1, *range(mark - 2, title, -1)]
    names = (_name_in(lines[idx]) for idx in candidates if 0 <= idx < len(lines))
    return next((name for name in names if name), None)


class AnssiFrontpageParser(FrontpageParser):
    """Page one gives the id, product, date and signer; the summary table on pages 3-6 gives the rest."""

    certification_body = "ANSSI"
    scheme = "FR"

    def parse_structured(self, document: dict[str, Any]) -> dict[str, Any]:
        """Parse page one of a Docling document."""
        return {**self._parse(_clean_blocks(_page_one_blocks(document))), **table_fields_structured(document)}

    def parse_text(self, text: str, text_with_newlines: str) -> dict[str, Any]:
        """Parse page one of a pdftotext rendering."""
        return {
            **self._parse(_clean_blocks(_page_one_lines(text_with_newlines))),
            **table_fields_text(text_with_newlines),
        }

    def _parse(self, blocks: list[str]) -> dict[str, Any]:
        """Extract the ids, product, date and signer from the blocks of page one."""
        ids, body = self._split_at_report_ids(self._restore_line_layout(blocks))
        anssi_id, eucc_id = _anssi_and_eucc_ids(ids)
        fields = {
            constants.TAG_CERT_ID: anssi_id or eucc_id,
            constants.TAG_EUCC_CERT_ID: eucc_id,
            constants.TAG_CERT_ITEM: _product(body) if ids else None,
            constants.TAG_REPORT_DATE: _report_date(body),
            constants.TAG_AUTHOR: _signer(body),
        }
        return {constants.TAG_CERT_LAB: self.certification_body, **{key: val for key, val in fields.items() if val}}

    def _restore_line_layout(self, blocks: list[str]) -> list[str]:
        """One block per printed line up to page two, with split ids and glued signature lines repaired."""
        page_two = next((idx for idx, block in enumerate(blocks) if _PAGE_TWO_RE.match(block)), len(blocks))
        return _unglued_lines(self._joined_broken_ids(blocks[:page_two]))

    def _joined_broken_ids(self, blocks: list[str]) -> list[str]:
        """Rejoin maintenance suffixes split off on id lines."""
        joined: list[str] = []
        for block in blocks:
            previous = joined[-1] if joined else ""
            if previous.endswith("-") and _ID_SUFFIX_RE.match(block) and self._report_id_matches(previous):
                joined[-1] += block
            else:
                joined.append(block)
        return [_BROKEN_ID_SUFFIX_RE.sub("-", block) if self._report_id_matches(block) else block for block in joined]

    def _split_at_report_ids(self, lines: list[str]) -> tuple[list[str], list[str]]:
        """The id lines (one, or several in a row) and the lines after them."""
        first = next((idx for idx, line in enumerate(lines) if self._is_report_id_line(line)), None)
        if first is None:
            return [], lines

        id_matches = [self._report_id_matches(lines[first])]
        for line in lines[first + 1 :]:
            matches = self._report_id_matches(line)
            if not any(match.start() == 0 for match in matches):
                break
            id_matches.append(matches)

        last = first + len(id_matches) - 1
        ids = [_clean_identity(match.group()) for matches in id_matches for match in matches]
        id_tail = lines[last][max(match.end() for match in id_matches[-1]) :].strip()
        return ids, ([id_tail] if id_tail else []) + lines[last + 1 :]

    def _is_report_id_line(self, line: str) -> bool:
        """Whether the line holds the report's own id, not a reference or re-issued certificate's."""
        if _REFERENCE_CERTIFICATE_RE.match(line) or _REISSUE_NOTE_RE.match(line):
            return False
        return bool(self._report_id_matches(line))

    def _report_id_matches(self, line: str) -> list[re.Match[str]]:
        """The line's report ids in order, without PP or nested ids."""
        matches = [match for match in self._cert_id_matches(line) if match.groupdict().get("type") != "PP"]
        return sorted((match for match in matches if not _is_nested(match, matches)), key=lambda match: match.start())

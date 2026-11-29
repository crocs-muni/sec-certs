from __future__ import annotations

import re
from typing import Any

from sec_certs import constants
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
_NAME_AFTER_TITLE_RE = re.compile(r"(?<=\binformation)\s+(?=[A-ZÀ-Þ])")
_SIGNED_RE = re.compile(r"^Sign[ée]\s*:\s*(?P<name>[^,]+)")
_RANK_RE = re.compile(
    r"^(?:Contre-amiral|Vice-amiral|Amiral|Capitaine de (?:vaisseau|frégate)|Général(?: de (?:brigade|division))?"
    r"|Colonel|Ingénieur général(?: de l.armement)?)\s+",
    re.IGNORECASE,
)

_RE_ISSUE_RE = re.compile(r"^(?:Annule et remplace|Cancel and replace)\b", re.IGNORECASE)
_REFERENCE_CERTIFICATE_RE = re.compile(r"^(?:Certificat de r[ée]f[ée]rence|Reference certificate)\b", re.IGNORECASE)
_NOTE_CONTINUATION_RE = re.compile(r"^(?:[^\W\d_A-ZÀ-Þ]+\b|\S+\s+du\s+\d)")
_COVER_STAMP_RE = re.compile(r"^(?:Courtesy translation\b|Docusign Envelope ID\b)", re.IGNORECASE)
_LETTERHEAD_RE = re.compile(
    r"^(?:P\s?R\s?E\s?M\s?I\s?E\s?R\s+M|Secr[ée]tariat g[ée]n[ée]ral|Secretariat General|Service central"
    r"|Agence nationale|Direction centrale|Central Directorate|Sch[ée]ma fran[çc]ais|et de la s[ée]curit[ée] nationale"
    r"|d[ée]fense$|des syst[èe]mes d|de la s[ée]curit[ée] des (?:syst|techno)|d.[ée]valuation et de certification"
    r"|5 1 b o|ecf\b"
    r"|(?:Rapport de (?:certification|maintenance)|Certification report|Maintenance report)"
    r"(?:\s*/\s*Certification report)?$)",
    re.IGNORECASE,
)

_ID_SUFFIX_RE = re.compile(r"^[MSR]\d+\b")
_BROKEN_ID_SUFFIX_RE = re.compile(r"(?:(?<=/\d\d)|(?<=/\d\d\d))(?:-\s*)?(?=[MSR]\d{2}\b)")
# An OCR'd scan has no form feed, so page one ends at the warning that opens page two.
_PAGE_TWO_RE = re.compile(r"^(?:Avertissement|Warning)\b", re.IGNORECASE)

_LETTER_CLOSING_RES = (_COVER_STAMP_RE, _DATE_LINE_RE, _SIGNER_TITLE_RE)
_PRODUCT_END_RES = (_MONTH_YEAR_RE, _REFERENCE_CERTIFICATE_RE)


def _matches_any(line: str, patterns: tuple[re.Pattern[str], ...]) -> bool:
    return any(pattern.match(line) for pattern in patterns)


def _is_signature_mark(line: str) -> bool:
    return _SIGNATURE_MARK_RE.fullmatch(line) is not None


def _is_letter_closing(line: str) -> bool:
    return _matches_any(line, _LETTER_CLOSING_RES) or _is_signature_mark(line)


def _first_match(pattern: re.Pattern[str], lines: list[str]) -> re.Match[str] | None:
    return next((match for match in map(pattern.match, lines) if match), None)


def _unglued_lines(blocks: list[str]) -> list[str]:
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


def _product(lines: list[str]) -> str:
    values: list[str] = []
    in_note = False
    for line in lines:
        is_note = _RE_ISSUE_RE.match(line) is not None
        if _is_letter_closing(line) or _matches_any(line, _PRODUCT_END_RES) or (values and is_note):
            break
        if is_note or (in_note and _NOTE_CONTINUATION_RE.match(line)):
            in_note = True
            continue
        in_note = False
        if not _LETTERHEAD_RE.match(line):
            values.append(line)

    product = ""
    for value in values:
        product += value if not product or product.endswith("/") else f" {value}"
    return _clean_identity(product)


def _date_from(rest: str, following: list[str]) -> str | None:
    text = rest
    for line in following:
        if _YEAR_RE.search(text) or _is_letter_closing(line) or _LETTERHEAD_RE.match(line):
            break
        text += f" {line}"
    date = _DATE_RE.search(text)
    return date.group("date").strip(" ,") if date else None


def _report_date(lines: list[str]) -> str | None:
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
    tokens = line.split()
    if not any(len(token) == 1 for token in tokens):
        return line
    words: list[str] = []
    previous = ""
    for token in tokens:
        fragment = len(token) == 1 or len(previous) == 1
        fragment |= previous.isupper() and token.isupper() and min(len(previous), len(token)) <= 2
        if words and fragment and not (previous[-1].islower() and token[0].isupper()):
            words[-1] += token
        else:
            words.append(token)
        previous = token
    return " ".join(words)


def _name_in(line: str) -> str | None:
    if _LETTERHEAD_RE.match(line) or _SIGNER_TITLE_RE.match(line):
        return None
    name = _RANK_RE.sub("", _despaced(line))
    words = name.split()
    is_name = 2 <= len(words) <= 4 and all(word[0].isupper() and not any(c.isdigit() for c in word) for word in words)
    return name if is_name else None


def _signer(lines: list[str]) -> str | None:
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


def _is_nested(match: re.Match[str], matches: list[re.Match[str]]) -> bool:
    return any(
        other.start() <= match.start() and match.end() <= other.end() and other.span() != match.span()
        for other in matches
    )


class AnssiFrontpageParser(FrontpageParser):
    certification_body = "ANSSI"
    scheme = "FR"

    def parse_structured(self, document: dict[str, Any]) -> dict[str, Any]:
        return self._parse(_clean_blocks(_page_one_blocks(document)))

    def parse_text(self, text: str, text_with_newlines: str) -> dict[str, Any]:
        return self._parse(_clean_blocks(_page_one_lines(text_with_newlines)))

    def _parse(self, blocks: list[str]) -> dict[str, Any]:
        cover_end = next((idx for idx, block in enumerate(blocks) if _PAGE_TWO_RE.match(block)), len(blocks))
        lines = _unglued_lines(self._joined_broken_ids(blocks[:cover_end]))
        ids, letter = self._split_at_report_ids(lines)
        anssi_id = next((cert_id for cert_id in ids if not cert_id.startswith("EUCC")), None)
        eucc_id = next((cert_id for cert_id in ids if cert_id.startswith("EUCC")), None)
        fields = {
            constants.TAG_CERT_ID: anssi_id or eucc_id,
            constants.TAG_EUCC_CERT_ID: eucc_id,
            constants.TAG_CERT_ITEM: _product(letter) if ids else None,
            constants.TAG_REPORT_DATE: _report_date(letter),
            constants.TAG_AUTHOR: _signer(letter),
        }
        return {constants.TAG_CERT_LAB: self.certification_body, **{key: val for key, val in fields.items() if val}}

    def _joined_broken_ids(self, blocks: list[str]) -> list[str]:
        joined: list[str] = []
        for block in blocks:
            previous = joined[-1] if joined else ""
            if previous.endswith("-") and _ID_SUFFIX_RE.match(block) and self._report_id_matches(previous):
                joined[-1] += block
            else:
                joined.append(block)
        return [_BROKEN_ID_SUFFIX_RE.sub("-", block) if self._report_id_matches(block) else block for block in joined]

    def _report_id_matches(self, line: str) -> list[re.Match[str]]:
        matches = [match for match in self._cert_id_matches(line) if match.groupdict().get("type") != "PP"]
        return sorted((match for match in matches if not _is_nested(match, matches)), key=lambda match: match.start())

    def _split_at_report_ids(self, lines: list[str]) -> tuple[list[str], list[str]]:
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
        if _REFERENCE_CERTIFICATE_RE.match(line) or _RE_ISSUE_RE.match(line):
            return False
        return bool(self._report_id_matches(line))

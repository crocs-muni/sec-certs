"""Organisation names from a table cell that prints each name above its address."""

from __future__ import annotations

import re

from sec_certs.utils.extract import normalize_match_string
from sec_certs.utils.frontpage.base import _LEGAL_FORM, _LEGAL_FORM_SUFFIX, _clean

# A street number glued after a name ("Gemalto 6 rue de la Verrerie")
_STREET_NUMBER_RE = re.compile(r"\s+\d[\d-]*,?\s.*$")
# A footnote mark after a name ("Oberthur Technologies1")
_FOOTNOTE_RE = re.compile(r"(?<=[A-Za-z])\s?\d$")
# The country that ends an address line ("Neubiberg, Allemagne")
_COUNTRY_END_RE = re.compile(
    r"(?:^|[\s,-])(?:France|Allemagne|Germany|Pays-Bas|Netherlands|Belgique|Belgium|Espagne|Spain|Italie|Italy"
    r"|Royaume-Uni|Kingdom|UK|Ecosse|Scotland|Suisse|Switzerland|Autriche|Austria|Su[eè]de|Sweden|Finlande|Finland"
    r"|[ÉE]tats-Unis|U\.?S\.?A|United States(?: of America)?|Cor[ée]e(?: du Sud)?|Korea|Japon|Japan|Chine|China"
    r"|Ta[iï]wan|Singapour|Singapore|Inde|India|Isra[eë]l|Canada|Australi[ea]|Irlande|Ireland|Norv[eè]ge|Norway"
    r"|Danemark|Denmark|Pologne|Poland|Luxembourg|Portugal|Hongrie|Hungary|R[ée]publique tch[eè]que|Czech Republic"
    r"|Turquie|Turkey|Malaisie|Malaysia|Br[ée]sil|Brazil|Cedex)\.?$",
    re.IGNORECASE,
)
# The last word of a wrapped name ("Oberthur" / "Technologies")
_NAME_TAIL_RE = re.compile(
    rf"^(?:{_LEGAL_FORM}\.?|Inc\.?|Technologies|Semiconductors|Solutions|Division|Systems|Security|Electronics"
    r"|Corporation|Group|International|Labs?)$",
    re.IGNORECASE,
)
_DIGIT_RE = re.compile(r"\d")


def _ends_address(line: str) -> bool:
    """Whether a line can close an address: it has a number or a country and does not run on."""
    line = _FOOTNOTE_RE.sub("", line)
    return bool(_DIGIT_RE.search(line) or _COUNTRY_END_RE.search(line)) and not line.endswith((",", "-", "–"))


def _is_name_line(line: str) -> bool:
    """Whether a line can be a name: capitalised, without numbers or country, no comma but a legal form's."""
    name = _FOOTNOTE_RE.sub("", line)
    return (
        name[:1].isupper()
        and not _DIGIT_RE.search(name)
        and not _COUNTRY_END_RE.search(name)
        and "," not in re.sub(_LEGAL_FORM_SUFFIX, "", name)
    )


def _is_glued_address(column: list[str], idx: int) -> bool:
    """Whether a line is another cell's address that Docling glued on: a number, the country, and a name below."""
    line = column[idx]
    return bool(_DIGIT_RE.search(line) and _COUNTRY_END_RE.search(line) and any(map(_is_name_line, column[idx + 1 :])))


def _is_next_name(column: list[str], idx: int) -> bool:
    """Whether a line names another organisation: a name after an address, with its own address below."""
    has_address_below = any(map(_DIGIT_RE.search, column[idx + 1 : idx + 4]))
    return _ends_address(column[idx - 1]) and _is_name_line(column[idx]) and has_address_below


def organizations(column: list[str]) -> list[str]:
    """The column's names: its first line unless it is a glued address, then each next name, rejoined if wrapped."""
    names: list[str] = []
    name_idx = -1
    for idx, line in enumerate(column):
        if _is_next_name(column, idx) if names else not _is_glued_address(column, idx):
            names.append(_STREET_NUMBER_RE.sub("", _FOOTNOTE_RE.sub("", line)))
            name_idx = idx
        elif names and idx == name_idx + 1 and _NAME_TAIL_RE.match(line):
            names[-1] += f" {line}"
    return [normalize_match_string(_clean(name)) for name in names]

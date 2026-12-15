from __future__ import annotations

import re
from datetime import date
from typing import Any

from sec_certs import constants
from sec_certs.utils.frontpage.base import _LEGAL_FORM
from sec_certs.utils.frontpage.nscib import _organization_of

_SESIP_DATE = r"(\d{4}-\d{2}-\d{2})"
_SESIP_CERT_ID_RE = re.compile(r"SESIP\s*-\s*\d{7,8}\s*-\s*\d{2}(?:\.\d+)?", re.I)
_SESIP_LEVEL_RE = re.compile(r"\bSESIP\s?([1-5])(?![.\d])")
_SESIP_SUMMARY_RE = re.compile(r"Summari[sz]ed", re.I)
_SESIP_ISSUE_RE = re.compile(r"of (?:1st )?issu\w*\s*:?\s*" + _SESIP_DATE, re.I)
_SESIP_EXPIRY_RE = re.compile(r"of expiry\s*:?\s*" + _SESIP_DATE, re.I)
# the security target date is not a validity date
_SESIP_VALIDITY_DATE_RE = re.compile(r"(?<!dated )" + _SESIP_DATE, re.I)
# converters put labels in the middle of values, so they are dropped first
_SESIP_LABELS_RE = re.compile(
    r"\bProduct\b(?!\s+Family)|\bSponsor\b|\(\s*and\b|\bdeveloper\s*\)|\bStandard\b|Assurance|\bValidity\b"
    r"|Evaluation\s+Facility|(?<!Under )\bScheme\b|ST\s+Reference|(?-i:\bPackage\b)",
    re.I,
)
# security target names contain the profile label too
_SESIP_PROFILE_LABEL_RE = re.compile(r"\s*\b(?:SESIP|Protection)\s+Profiles?\b(?!\s+for)", re.I)
# the standard ends differently in each template
_SESIP_ST_RE = re.compile(
    r".*(?:\(ISO/IEC 15408\)|ISO/IEC 15408-3\)|\(CEM\) v3\.1, rev 5|COMMON CRITERIA)[\s,;:&]*(.*?)(?i:Summari[sz]ed)"
)
_SESIP_AUGMENTATION_RE = re.compile(
    r"\s*(?:\(with source code review\)\s*)?with\s+(.*Resistance(?:\W+Isolation of (?:Platform|Application)(?: Parts)?)?)",
    re.I,
)
_SESIP_PROFILE_RE = re.compile(r"[\W_]*(.*?)\s*(?:\bAs\s+)?(?:evaluated by|Date of|$)", re.I)
# docling repeats merged table cells
_SESIP_PRODUCT_RE = re.compile(
    r"declares that\s+(?!.*declares that)(?P<product>.+)(?<!\sof)(?:\s+of)+\s+(?P<developer>.+?)(?:\s+in\s+.*?)?"
    r"\s+complies to",
    re.I,
)
# docling puts the end of a long product line after the "of" line
_SESIP_STRAY_VERSION_RE = re.compile(r"(version\s+\S+|\d+(?:\.\d+)*)\s+", re.I)
_SESIP_LAB_RE = re.compile(r"evaluated by\s*:?\s*(?:As\s+)?(.+?)(?:\s+located in|\s+Under scheme|\s+Date of|$)", re.I)
_SESIP_EN_RE = re.compile(r"EN\s*17927\s*:\s*(\d{4})")
# OCR of the logos may leave a few characters between the parts
_SESIP_GP_RE = re.compile(r"GP_FST_070\W*Public\s+Release\D{0,10}?v\s*(\d+\.\d+)", re.I)
_SESIP_OLD_STANDARD_RE = re.compile(r"Platforms\s*(?:\(SESIP\))?\s*v\s*(\d+\.\d+)(,.{0,20}?GP_FST_070)?", re.I)
# docling sometimes moves the version right after "Under scheme:"
_SESIP_SCHEME_RE = re.compile(r"(?:Procedures\b\D{0,20}?|Under scheme:\s*)\b[vV]\s*(\d+\.\d+)", re.I)


def _sesip_value(match: re.Match[str] | None, group: int | str = 1) -> str | None:
    value = re.sub(r"[\s,;:&]+$", "", match.group(group)) if match else ""
    return value or None


def _sesip_organisation(value: str | None) -> str | None:
    if not value:
        return None
    value = _organization_of(re.sub(r",?\s+\d.*$", "", value))
    return re.sub(r"[\s,;:&]+$", "", value) or None


_LEGAL_SUFFIX_RE = re.compile(rf"[\s,]+{_LEGAL_FORM}\.?(?:,?\s+{_LEGAL_FORM}\.?)*$")


def strip_legal_form(value: str) -> str:
    """'SGS Brightsight B.V.' -> 'SGS Brightsight'"""
    return _LEGAL_SUFFIX_RE.sub("", value).strip()


def _sesip_standard(text: str) -> str | None:
    if m := _SESIP_EN_RE.search(text):
        return f"EN 17927:{m.group(1)}"
    if m := _SESIP_GP_RE.search(text):
        return f"GP_FST_070 v{m.group(1)}"
    if m := _SESIP_OLD_STANDARD_RE.search(text):
        return f"GP_FST_070 v{m.group(1)}" if m.group(2) else f"SESIP v{m.group(1)}"
    return None


def _iso_date(value: str | None) -> str | None:
    try:
        return date.fromisoformat(value).isoformat() if value else None
    except ValueError:
        return None


def parse_sesip_frontpage(text: str) -> dict[str, Any]:
    """
    Extract the fields of a SESIP certificate by the phrases next to the values, so that labels
    incorrectly converted do not matter. A field that is not found is None.
    """
    # docling writes tables to txt as markdown - only safeguard for bad config
    text = re.sub(r"\|?-{3,}\|?", " ", text).replace("|", " ")
    text = re.sub(r"\s+", " ", re.sub(r"[\u2010-\u2015]", "-", text))
    text = re.sub(r"\s+", " ", _SESIP_LABELS_RE.sub(" ", text))
    cert_id = _SESIP_CERT_ID_RE.search(text)
    summary = _SESIP_SUMMARY_RE.search(text)
    level = _SESIP_LEVEL_RE.search(text, summary.end() if summary else 0)
    assurance = _SESIP_PROFILE_LABEL_RE.sub("", text[level.end() :]) if level else ""
    augmentation = _SESIP_AUGMENTATION_RE.match(assurance)
    profile = _sesip_value(_SESIP_PROFILE_RE.match(assurance, augmentation.end() if augmentation else 0))

    issue = m.group(1) if (m := _SESIP_ISSUE_RE.search(text)) else None
    expiry = m.group(1) if (m := _SESIP_EXPIRY_RE.search(text)) else None
    # converters may move a date away from its label
    dates = sorted(set(_SESIP_VALIDITY_DATE_RE.findall(text)))
    if len(dates) == 2 and (issue is None or expiry is None or issue >= expiry):
        issue, expiry = dates

    product = _SESIP_PRODUCT_RE.search(text)
    item, developer = _sesip_value(product, "product"), _sesip_value(product, "developer")
    if item and developer and (stray := _SESIP_STRAY_VERSION_RE.match(developer)):
        item, developer = f"{item} {stray.group(1)}", developer[stray.end() :]
    return {
        constants.TAG_CERT_ID: re.sub(r"\s", "", cert_id.group()).upper() if cert_id else None,
        "assurance_level": f"SESIP{level.group(1)}" if level else None,
        "issue_date": _iso_date(issue),
        "expiry_date": _iso_date(expiry),
        constants.TAG_CERT_ITEM: item,
        constants.TAG_DEVELOPER: _sesip_organisation(developer),
        constants.TAG_CERT_LAB: _sesip_value(_SESIP_LAB_RE.search(text)),
        "augmentations": _sesip_value(augmentation),
        "sesip_profile": None if profile is None or re.search(r"\bNone\b", profile) else profile,
        "st_reference": _sesip_value(_SESIP_ST_RE.search(text)),
        "standard": _sesip_standard(text),
        "scheme_version": f"v{m.group(1)}" if (m := _SESIP_SCHEME_RE.search(text)) else None,
    }

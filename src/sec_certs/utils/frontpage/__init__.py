from sec_certs.utils.frontpage.base import FrontpageParser
from sec_certs.utils.frontpage.bsi import BSIFrontpageParser
from sec_certs.utils.frontpage.canada import CanadaFrontpageParser
from sec_certs.utils.frontpage.niap import NIAPFrontpageParser
from sec_certs.utils.frontpage.nscib import NSCIBFrontpageParser

__all__ = [
    "FrontpageParser",
    "BSIFrontpageParser",
    "CanadaFrontpageParser",
    "NIAPFrontpageParser",
    "NSCIBFrontpageParser",
    "scheme_frontpage_parsers",
]

scheme_frontpage_parsers: dict[str, FrontpageParser] = {
    "NL": NSCIBFrontpageParser(),
    "CA": CanadaFrontpageParser(),
    "US": NIAPFrontpageParser(),
    "DE": BSIFrontpageParser(),
}

from collections.abc import Generator
from importlib.resources import as_file, files
from pathlib import Path

import pytest
import tests.data.cc.frontpage

from sec_certs import constants
from sec_certs.configuration import config
from sec_certs.utils.frontpage import (
    AnssiFrontpageParser,
    BSIFrontpageParser,
    CanadaFrontpageParser,
    NSCIBFrontpageParser,
)
from sec_certs.utils.frontpage.nscib import _organization_of


@pytest.fixture(scope="module")
def frontpage_dir() -> Generator[Path, None, None]:
    with as_file(files(tests.data.cc.frontpage)) as path:
        yield path


@pytest.fixture
def docling_converter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "pdf_converter", "docling")


NSCIB_TRUSTCB_EXPECTED = {
    constants.TAG_CERT_ID: "NSCIB-CC-2400046-01-CR",
    constants.TAG_CERT_ITEM: (
        "Cisco Secure Firewall Threat Defense (FTD) 7.4 with Secure Firewall Management Center (FMC) 7.4 "
        "and Secure Client 5.1"
    ),
    constants.TAG_DEVELOPER: "Cisco Systems, Inc",
    constants.TAG_SPONSOR: "Cisco Systems, Inc",
    constants.TAG_CERT_LAB: "SGS Brightsight B.V",
    constants.TAG_EVAL_FACILITY: "SGS Brightsight B.V",
    constants.TAG_REPORT_VERSION: "1",
    constants.TAG_PROJECT_NUMBER: "NSCIB-2400046-01",
    constants.TAG_AUTHOR: "Kjartan Jæger Kvassnes",
    constants.TAG_REPORT_DATE: "23 March 2025",
}

NSCIB_TUV_EXPECTED = {
    constants.TAG_CERT_ID: "NSCIB-CC-234008-CR",
    constants.TAG_CERT_ITEM: "TrustWare 3.0 (v3.0.5",
    constants.TAG_DEVELOPER: "Samsung Electronics Co., Ltd",
    constants.TAG_SPONSOR: "Samsung Electronics Co., Ltd",
    constants.TAG_CERT_LAB: "Brightsight",
    constants.TAG_EVAL_FACILITY: "Brightsight",
    constants.TAG_REPORT_VERSION: "1",
    constants.TAG_PROJECT_NUMBER: "234008",
    constants.TAG_AUTHOR: "Denise Cater",
    constants.TAG_REPORT_DATE: "9 October 2019",
}


@pytest.fixture(scope="module")
def nscib_parser() -> NSCIBFrontpageParser:
    return NSCIBFrontpageParser()


@pytest.mark.parametrize(
    ("name", "expected"),
    [("nscib_report_trustcb", NSCIB_TRUSTCB_EXPECTED), ("nscib_report_tuv", NSCIB_TUV_EXPECTED)],
)
@pytest.mark.parametrize("converter", ["pdftotext", "docling"])
def test_nscib_text(
    nscib_parser: NSCIBFrontpageParser, frontpage_dir: Path, name: str, expected: dict[str, str], converter: str
):
    items = nscib_parser.parse(frontpage_dir / converter / f"{name}.txt")

    assert items.pop(constants.TAG_PARSE_STRATEGY) == "text"
    assert items == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [("nscib_report_trustcb", NSCIB_TRUSTCB_EXPECTED), ("nscib_report_tuv", NSCIB_TUV_EXPECTED)],
)
@pytest.mark.usefixtures("docling_converter")
def test_nscib_structured(nscib_parser: NSCIBFrontpageParser, frontpage_dir: Path, name: str, expected: dict[str, str]):
    items = nscib_parser.parse(frontpage_dir / "docling" / f"{name}.txt", frontpage_dir / "docling" / f"{name}.json")

    assert items.pop(constants.TAG_PARSE_STRATEGY) == "structured"
    assert items == expected


def test_nscib_converters_agree_on_hyphenated_project_number(nscib_parser: NSCIBFrontpageParser, frontpage_dir: Path):
    pdftotext = nscib_parser.parse(frontpage_dir / "pdftotext" / "nscib_report_trustcb.txt")
    docling = nscib_parser.parse(frontpage_dir / "docling" / "nscib_report_trustcb.txt")

    assert pdftotext[constants.TAG_PROJECT_NUMBER] == "NSCIB-2400046-01"
    assert docling[constants.TAG_PROJECT_NUMBER] == "NSCIB-2400046-01"


@pytest.mark.parametrize(
    ("name", "cert_id", "facility", "author", "report_date"),
    [
        ("nscib_report_tuv_2020", "NSCIB-CC-0176780-CR", "Brightsight", "Wouter Slegers", "20 August 2020"),
        ("nscib_report_tuv_2022", "NSCIB-CC-0392006-CR", "SGS Brightsight B.V", "Andy Brown", "31 August 2022"),
    ],
)
def test_nscib_further_templates(
    nscib_parser: NSCIBFrontpageParser,
    frontpage_dir: Path,
    name: str,
    cert_id: str,
    facility: str,
    author: str,
    report_date: str,
):
    items = nscib_parser.parse(frontpage_dir / "pdftotext" / f"{name}.txt")

    assert items[constants.TAG_CERT_ID] == cert_id
    assert items[constants.TAG_CERT_LAB] == facility
    assert items[constants.TAG_AUTHOR] == author
    assert items[constants.TAG_REPORT_DATE] == report_date


def test_nscib_cert_lab_has_no_leading_whitespace(nscib_parser: NSCIBFrontpageParser, frontpage_dir: Path):
    for name in ("nscib_report_trustcb", "nscib_report_tuv"):
        cert_lab = nscib_parser.parse(frontpage_dir / "pdftotext" / f"{name}.txt")[constants.TAG_CERT_LAB]
        assert cert_lab == cert_lab.strip()
        assert cert_lab.split(" ")[0].upper()


def test_nscib_ignores_letterhead_labels(nscib_parser: NSCIBFrontpageParser, frontpage_dir: Path):
    items = nscib_parser.parse(frontpage_dir / "pdftotext" / "nscib_report_tuv.txt")

    assert "Westervoortsedijk" not in items[constants.TAG_CERT_ITEM]
    assert "NL815820380B01" not in str(items)


def test_nscib_colon_in_certified_item_is_not_a_label(nscib_parser: NSCIBFrontpageParser, tmp_path: Path):
    report = tmp_path / "colon.txt"
    report.write_text(
        "\n".join(
            [
                "Certification Report",
                "Acme SecureCore: Crypto Edition",
                "v2.1 (build 42)",
                "Sponsor and developer: Acme Systems, Inc.",
                "1 Acme Way",
                "Report number: NSCIB-CC-2400099-01-CR",
                "Date: 1 January 2025",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    items = nscib_parser.parse(report)

    assert items[constants.TAG_CERT_ITEM] == "Acme SecureCore: Crypto Edition v2.1 (build 42"
    assert items[constants.TAG_DEVELOPER] == "Acme Systems, Inc"
    assert items[constants.TAG_CERT_ID] == "NSCIB-CC-2400099-01-CR"


@pytest.mark.parametrize(
    ("merged", "expected"),
    [
        ("AKD d.o.o. Savska cesta 31, 10 000 Zagreb, Republic of Croatia", "AKD d.o.o."),
        ("AKD D.O.O. Savska cesta 31, 10 000 Zagreb", "AKD D.O.O."),
        ("Cisco Systems, Inc. 170 West Tasman Drive 95134 San Jose, CA USA", "Cisco Systems, Inc."),
        ("SGS Brightsight B.V. Brassersplein 2 2612 CT Delft The Netherlands", "SGS Brightsight B.V."),
        ("Entrust Minneapolis1187 Park Place Shakopee, MN 55379 USA", "Entrust"),
        ("Brightsight", "Brightsight"),
    ],
)
def test_nscib_organization_trimmed_off_merged_address(merged: str, expected: str):
    assert _organization_of(merged) == expected


def test_nscib_soft_hyphen_in_prose_is_dropped(nscib_parser: NSCIBFrontpageParser, tmp_path: Path):
    report = tmp_path / "hyphenated.txt"
    report.write_text(
        "Certification Report\nAcme Secure\u00adCore\nReport number: NSCIB-CC-2400099-01-CR\n",
        encoding="utf-8",
    )

    assert nscib_parser.parse(report)[constants.TAG_CERT_ITEM] == "Acme SecureCore"


def test_nscib_unbalanced_parenthesis_is_still_trimmed(nscib_parser: NSCIBFrontpageParser, tmp_path: Path):
    report = tmp_path / "unbalanced.txt"
    report.write_text(
        "Certification Report\nAcme SecureCore v1.0)\nReport number: NSCIB-CC-2400099-01-CR\n",
        encoding="utf-8",
    )

    assert nscib_parser.parse(report)[constants.TAG_CERT_ITEM] == "Acme SecureCore v1.0"


def test_nscib_address_trimmed_when_label_and_value_share_a_block(nscib_parser: NSCIBFrontpageParser, tmp_path: Path):
    report = tmp_path / "merged_label.txt"
    report.write_text(
        "\n".join(
            [
                "Certification Report",
                "Acme SecureCore",
                "Sponsor: Veridos GmbH, Identity Solutions Prinzregentenstr. 161 1677 Munchen Germany",
                "Report number: NSCIB-CC-2300088-01-CR2",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    assert nscib_parser.parse(report)[constants.TAG_SPONSOR] == "Veridos GmbH"


def test_nscib_spaced_dash_in_certified_item_is_kept(nscib_parser: NSCIBFrontpageParser, tmp_path: Path):
    report = tmp_path / "dash.txt"
    report.write_text(
        "Certification Report\nAcme SecureCore - Crypto Edition\nReport number: NSCIB-CC-2400099-01-CR\n",
        encoding="utf-8",
    )

    items = nscib_parser.parse(report)

    assert items[constants.TAG_CERT_ITEM] == "Acme SecureCore - Crypto Edition"


def test_nscib_fields_survive_a_missing_cert_id(nscib_parser: NSCIBFrontpageParser, tmp_path: Path):
    report = tmp_path / "no_id.txt"
    report.write_text(
        "Certification Report\nAcme SecureCore\nEvaluation facility: Riscure B.V.\nDate: 1 January 2025\n",
        encoding="utf-8",
    )

    items = nscib_parser.parse(report)

    assert constants.TAG_CERT_ID not in items
    assert items[constants.TAG_CERT_LAB] == "Riscure B.V"
    assert items[constants.TAG_REPORT_DATE] == "1 January 2025"
    assert items[constants.TAG_CERT_ITEM] == "Acme SecureCore"


def test_nscib_scheme_prefixed_title_is_recognized(nscib_parser: NSCIBFrontpageParser, tmp_path: Path):
    report = tmp_path / "eucc_title.txt"
    report.write_text(
        "\n".join(
            [
                "EUCC Certification Report",
                "ZTE OTN Solution v1.10",
                "Sponsor and developer: ZTE Corporation",
                "Report number: EUCC-3110-2026-2500102-01",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    items = nscib_parser.parse(report)

    assert items[constants.TAG_CERT_ITEM] == "ZTE OTN Solution v1.10"
    assert items[constants.TAG_DEVELOPER] == "ZTE Corporation"


def test_nscib_reference_line_is_not_a_title(nscib_parser: NSCIBFrontpageParser, tmp_path: Path):
    report = tmp_path / "reference_line.txt"
    report.write_text(
        "\n".join(
            [
                "TNO CERTIFICATION",
                "NSCIB-CC-05-6609 Certification Report",
                "Laan van Westenenk 501 P.O. Box 541 7300 AM Apeldoorn",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    assert nscib_parser.parse(report) == {}


def test_nscib_non_report_yields_nothing(nscib_parser: NSCIBFrontpageParser, tmp_path: Path):
    not_a_report = tmp_path / "empty.txt"
    not_a_report.write_text("Lorem ipsum dolor sit amet.\n", encoding="utf-8")

    assert nscib_parser.parse(not_a_report) == {}


@pytest.fixture(scope="module")
def canada_parser() -> CanadaFrontpageParser:
    return CanadaFrontpageParser()


CANADA_HSL_EXPECTED = {
    constants.TAG_CERT_ID: "544-EWA",
    constants.TAG_CERT_LAB: "CANADA",
    constants.TAG_CERT_ITEM: (
        "High Sec Labs SK21PH-4, SK41PH-4, DK22PH-4, DK42PH-4, SK81PH-4, DK82PH-4, SX42PH-4, SX82PH-4 "
        "Firmware Version 44404-E7E7 Peripheral Sharing Devices"
    ),
    constants.TAG_REPORT_DATE: "20 November 2023",
}

CANADA_THYCOTIC_EXPECTED = {
    constants.TAG_CERT_ID: "383-4-445",
    constants.TAG_CERT_LAB: "CANADA",
    constants.TAG_CERT_ITEM: "Thycotic Secret Server Government Edition v10.0",
    constants.TAG_REPORT_VERSION: "1.1",
    constants.TAG_REPORT_DATE: "23 October 2018",
}

CANADA_MCAFEE_HERCULES_EXPECTED = {
    constants.TAG_CERT_ID: "383-4-88-CR",
    constants.TAG_CERT_LAB: "CANADA",
    constants.TAG_CERT_ITEM: "McAfee® Hercules® Policy Auditor v4.5 and McAfee® Hercules® Remediation Manager v4.5",
    constants.TAG_REPORT_VERSION: "1.1",
    constants.TAG_REPORT_DATE: "11 April 2008",
}

CANADA_NETAPP_EXPECTED = {
    constants.TAG_CERT_ID: "383-4-263-CR",
    constants.TAG_CERT_LAB: "CANADA",
    constants.TAG_CERT_ITEM: "NetApp Clustered Data ONTAP® 8.2.1",
    constants.TAG_REPORT_VERSION: "1.0",
    constants.TAG_REPORT_DATE: "5 January 2015",
}

CANADA_REPORTS = [
    ("canada_report_hsl", CANADA_HSL_EXPECTED),
    ("canada_report_thycotic", CANADA_THYCOTIC_EXPECTED),
    ("canada_report_mcafee_hercules", CANADA_MCAFEE_HERCULES_EXPECTED),
    ("canada_report_netapp", CANADA_NETAPP_EXPECTED),
]


@pytest.mark.parametrize(("name", "expected"), CANADA_REPORTS)
def test_canada_text(canada_parser: CanadaFrontpageParser, frontpage_dir: Path, name: str, expected: dict[str, str]):
    items = canada_parser.parse(frontpage_dir / "pdftotext" / f"{name}.txt")

    assert items.pop(constants.TAG_PARSE_STRATEGY) == "text"
    assert items == expected


@pytest.mark.parametrize(("name", "expected"), CANADA_REPORTS)
@pytest.mark.usefixtures("docling_converter")
def test_canada_structured(
    canada_parser: CanadaFrontpageParser, frontpage_dir: Path, name: str, expected: dict[str, str]
):
    items = canada_parser.parse(frontpage_dir / "docling" / f"{name}.txt", frontpage_dir / "docling" / f"{name}.json")

    assert items.pop(constants.TAG_PARSE_STRATEGY) == "structured"
    assert items == expected


def test_canada_further_template(canada_parser: CanadaFrontpageParser, frontpage_dir: Path):
    items = canada_parser.parse(frontpage_dir / "pdftotext" / "canada_report_mcafee.txt")

    assert items[constants.TAG_CERT_ID] == "383-4-396"
    assert items[constants.TAG_CERT_LAB] == "CANADA"
    assert items[constants.TAG_CERT_ITEM] == (
        "McAfee Threat Intelligence Exchange 2.0.0 and Data Exchange Layer 3.0.0 with ePolicy Orchestrator 5.3.2"
    )
    assert items[constants.TAG_REPORT_VERSION] == "1.0"
    assert items[constants.TAG_REPORT_DATE] == "30 November 2016"


CANADA_DELL_EXPECTED = {
    constants.TAG_CERT_ID: "383-4-480",
    constants.TAG_CERT_LAB: "CANADA",
    constants.TAG_CERT_ITEM: "Dell EMC™ Isilon with OneFS v8.2.0.0",
    constants.TAG_DEVELOPER: "Dell EMC",
    constants.TAG_REPORT_VERSION: "1.0",
    constants.TAG_REPORT_DATE: "31 January 2020",
}


@pytest.mark.usefixtures("docling_converter")
def test_canada_structured_developer(canada_parser: CanadaFrontpageParser, frontpage_dir: Path):
    items = canada_parser.parse(
        frontpage_dir / "docling" / "canada_report_dell.txt", frontpage_dir / "docling" / "canada_report_dell.json"
    )

    assert items.pop(constants.TAG_PARSE_STRATEGY) == "structured"
    assert items == CANADA_DELL_EXPECTED


def test_canada_text_developer(canada_parser: CanadaFrontpageParser, frontpage_dir: Path):
    items = canada_parser.parse(frontpage_dir / "pdftotext" / "canada_report_dell.txt")

    assert items.pop(constants.TAG_PARSE_STRATEGY) == "text"
    assert items == CANADA_DELL_EXPECTED


def test_canada_text_developer_under_wrapped_product_name(canada_parser: CanadaFrontpageParser):
    text = (
        "COMMON CRITERIA CERTIFICATION REPORT\nMarket Central SecureSwitch® Fiber Optic\nSwitch Models: A, B\n"
        "Market Central, Inc.\n25 June 2020\n383-4-506\nV1.0\n"
    )

    items = canada_parser.parse_text(text.replace("\n", " "), text)

    assert items[constants.TAG_DEVELOPER] == "Market Central, Inc"
    assert items[constants.TAG_CERT_ITEM] == "Market Central SecureSwitch® Fiber Optic Switch Models: A, B"


def test_canada_text_wrapped_product_name_starting_like_it_is_not_a_developer(canada_parser: CanadaFrontpageParser):
    text = (
        "COMMON CRITERIA CERTIFICATION REPORT\nMcAfee Threat Intelligence Exchange 2.0.0 and\n"
        "McAfee Data Exchange Layer\n30 November 2016\n383-4-396\n"
    )

    items = canada_parser.parse_text(text.replace("\n", " "), text)

    assert constants.TAG_DEVELOPER not in items
    assert items[constants.TAG_CERT_ITEM] == (
        "McAfee Threat Intelligence Exchange 2.0.0 and McAfee Data Exchange Layer"
    )


def test_canada_report_version_ignores_product_version(canada_parser: CanadaFrontpageParser):
    text = "COMMON CRITERIA CERTIFICATION REPORT\nFortiManager 6.2\n7 November 2022\n573-LSS\n"

    items = canada_parser.parse_text(text.replace("\n", " "), text)

    assert items[constants.TAG_CERT_ITEM] == "FortiManager 6.2"
    assert constants.TAG_REPORT_VERSION not in items


def _docling_document(blocks: list[str]) -> dict:
    return {"texts": [{"text": block} for block in blocks]}


def test_canada_title_keeps_all_caps_product_words(canada_parser: CanadaFrontpageParser):
    text = "COMMON CRITERIA CERTIFICATION REPORT\nIBM Security QRadar 7.4\n31 January 2020\n383-4-480\n"

    items = canada_parser.parse_text(text.replace("\n", " "), text)

    assert items[constants.TAG_CERT_ITEM] == "IBM Security QRadar 7.4"
    assert items[constants.TAG_REPORT_DATE] == "31 January 2020"


def test_canada_structured_wrapped_product_name_is_not_a_developer(canada_parser: CanadaFrontpageParser):
    items = canada_parser.parse_structured(
        _docling_document(
            [
                "COMMON CRITERIA CERTIFICATION REPORT",
                "High Sec Labs SK21PH-4, SK41PH-4",
                "Firmware Version 44404-E7E7 Peripheral Sharing Devices",
                "20 November 2023",
                "544-EWA",
            ]
        )
    )

    assert constants.TAG_DEVELOPER not in items
    assert items[constants.TAG_CERT_ITEM] == (
        "High Sec Labs SK21PH-4, SK41PH-4 Firmware Version 44404-E7E7 Peripheral Sharing Devices"
    )


def test_canada_structured_developer_by_legal_form(canada_parser: CanadaFrontpageParser):
    items = canada_parser.parse_structured(
        _docling_document(
            ["COMMON CRITERIA CERTIFICATION REPORT", "FortiGate 7.0", "Fortinet, Inc.", "31 January 2020", "383-4-480"]
        )
    )

    assert items[constants.TAG_DEVELOPER] == "Fortinet, Inc"
    assert items[constants.TAG_CERT_ITEM] == "FortiGate 7.0"


def test_canada_structured_legacy_issued_by_is_not_a_developer(canada_parser: CanadaFrontpageParser):
    items = canada_parser.parse_structured(
        _docling_document(
            [
                "Certification Report",
                "NetApp Clustered Data ONTAP® 8.2.1",
                "Issued by:",
                "Communications Security Establishment Certification Body Document number : 383-4-263-CR",
            ]
        )
    )

    assert constants.TAG_DEVELOPER not in items
    assert items[constants.TAG_CERT_ITEM] == "NetApp Clustered Data ONTAP® 8.2.1"


@pytest.mark.usefixtures("docling_converter")
def test_canada_docling_text_is_not_parsed_without_json(canada_parser: CanadaFrontpageParser, frontpage_dir: Path):
    items = canada_parser.parse(frontpage_dir / "docling" / "canada_report_mcafee_hercules.txt")

    assert items == {}


def test_canada_non_report_yields_nothing(canada_parser: CanadaFrontpageParser, tmp_path: Path):
    not_a_report = tmp_path / "empty.txt"
    not_a_report.write_text("Lorem ipsum dolor sit amet.\n", encoding="utf-8")

    assert canada_parser.parse(not_a_report) == {}


@pytest.fixture(scope="module")
def bsi_parser() -> BSIFrontpageParser:
    return BSIFrontpageParser()


BSI_EUCC_EXPECTED = {
    constants.TAG_CERT_ID: "BSI-DSZ-CC-0904-V3-2026",
    constants.TAG_EUCC_CERT_ID: "EUCC-3087-2026-0012",
    constants.TAG_CERT_LAB: "BSI",
    constants.TAG_CERT_ITEM: "TCOS FlexCert Version 2.0 Release 2/SLC52",
    constants.TAG_DEVELOPER: "Deutsche Telekom Security GmbH",
}

BSI_1999_EXPECTED = {
    constants.TAG_CERT_ID: "BSI-DSZ-CC-0153-1999",
    constants.TAG_CERT_LAB: "BSI",
    constants.TAG_CERT_ITEM: "Philips Smart Card Controller P8WE5032V0B",
    constants.TAG_DEVELOPER: "Philips Semiconductors Hamburg Unternehmensbereich der Philips GmbH Business Line Identification",
}

BSI_2003_EXPECTED = {
    constants.TAG_CERT_ID: "BSI-DSZ-CC-0225-2003",
    constants.TAG_CERT_LAB: "BSI",
    constants.TAG_CERT_ITEM: (
        "IBM LPAR for POWER 4 for the IBM pSeries Firmware Releases: 3R031021 (p630), 3K031021 (p650) "
        "and 3H031021 (p690"
    ),
    constants.TAG_DEVELOPER: "IBM Corporation",
}

BSI_2020_DE_EXPECTED = {
    constants.TAG_CERT_ID: "BSI-DSZ-CC-1063-2020",
    constants.TAG_CERT_LAB: "BSI",
    constants.TAG_CERT_ITEM: "c-secure-ident, Version 2.0",
    constants.TAG_DEVELOPER: "c-trace GmbH",
}

BSI_2020_SPONSOR_EXPECTED = {
    constants.TAG_CERT_ID: "BSI-DSZ-CC-0831-V2-2020",
    constants.TAG_CERT_LAB: "BSI",
    constants.TAG_CERT_ITEM: "SMGW, Version 1.1",
    constants.TAG_DEVELOPER: "OpenLimit SignCubes GmbH",
    constants.TAG_SPONSOR: "Power Plus Communications AG",
}

BSI_MAINTENANCE_2008_EXPECTED = {
    constants.TAG_CERT_ID: "BSI-DSZ-CC-0386-2006-MA-04",
    constants.TAG_CERT_LAB: "BSI",
    constants.TAG_CERT_ITEM: "ZKA SECCOS Sig v1.5.3",
    constants.TAG_DEVELOPER: "Sagem Orga GmbH",
}

BSI_MAINTENANCE_2022_DE_EXPECTED = {
    constants.TAG_CERT_ID: "BSI-DSZ-CC-0862-V2-2021-MA-02",
    constants.TAG_CERT_LAB: "BSI",
    constants.TAG_CERT_ITEM: "POLYAS CORE, Version 2.5.4",
    constants.TAG_DEVELOPER: "Polyas GmbH",
}

BSI_REASSESSMENT_2023_EXPECTED = {
    constants.TAG_CERT_ID: "BSI-DSZ-CC-1188-2023-RA-02",
    constants.TAG_CERT_LAB: "BSI",
    constants.TAG_CERT_ITEM: "TCOS ID Version 3.0 Release 1/P71",
    constants.TAG_DEVELOPER: "Deutsche Telekom Security GmbH",
}

# A protection profile report: no BSI-DSZ id and no product, only the EUCC id
BSI_EUCC_PP_EXPECTED = {
    constants.TAG_CERT_ID: "EUCC-3087-2026-0006",
    constants.TAG_EUCC_CERT_ID: "EUCC-3087-2026-0006",
    constants.TAG_CERT_LAB: "BSI",
}

BSI_REPORTS = [
    ("bsi_eucc_report", BSI_EUCC_EXPECTED),
    ("bsi_report_1999", BSI_1999_EXPECTED),
    ("bsi_report_2003", BSI_2003_EXPECTED),
    ("bsi_report_2020_de", BSI_2020_DE_EXPECTED),
    ("bsi_report_2020_sponsor", BSI_2020_SPONSOR_EXPECTED),
    ("bsi_maintenance_2008", BSI_MAINTENANCE_2008_EXPECTED),
    ("bsi_maintenance_2022_de", BSI_MAINTENANCE_2022_DE_EXPECTED),
    ("bsi_reassessment_2023", BSI_REASSESSMENT_2023_EXPECTED),
    ("bsi_eucc_pp_report", BSI_EUCC_PP_EXPECTED),
]


@pytest.mark.parametrize(("name", "expected"), BSI_REPORTS)
def test_bsi_text(bsi_parser: BSIFrontpageParser, frontpage_dir: Path, name: str, expected: dict[str, str]):
    items = bsi_parser.parse(frontpage_dir / "pdftotext" / f"{name}.txt")

    assert items.pop(constants.TAG_PARSE_STRATEGY) == "text"
    assert items == expected


@pytest.mark.parametrize(("name", "expected"), BSI_REPORTS)
@pytest.mark.usefixtures("docling_converter")
def test_bsi_structured(bsi_parser: BSIFrontpageParser, frontpage_dir: Path, name: str, expected: dict[str, str]):
    items = bsi_parser.parse(frontpage_dir / "docling" / f"{name}.txt", frontpage_dir / "docling" / f"{name}.json")

    assert items.pop(constants.TAG_PARSE_STRATEGY) == "structured"
    assert items == expected


def test_bsi_report_without_title(bsi_parser: BSIFrontpageParser, frontpage_dir: Path):
    items = bsi_parser.parse(frontpage_dir / "pdftotext" / "bsi_certificate_page.txt")

    assert items == {
        constants.TAG_CERT_ID: "BSI-DSZ-CC-1248-2026",
        constants.TAG_CERT_LAB: "BSI",
        constants.TAG_CERT_ITEM: "SUSE Linux Enterprise Server 15 SP4",
        constants.TAG_DEVELOPER: "SUSE Software Solutions Germany GmbH",
        constants.TAG_PARSE_STRATEGY: "text",
    }


def test_bsi_two_digit_version_in_administration_id(bsi_parser: BSIFrontpageParser):
    document = _docling_document(
        [
            "EUCC-3087-2026-04-0005 Administration ID BSI-DSZ-CC-0827-V11-2026",
            "for",
            "Infineon Technologies Security Controller M9900 A22",
            "from",
            "Infineon Technologies AG",
        ]
    )

    items = bsi_parser.parse_structured(document)

    assert items[constants.TAG_CERT_ID] == "BSI-DSZ-CC-0827-V11-2026"
    assert items[constants.TAG_EUCC_CERT_ID] == "EUCC-3087-2026-04-0005"


def test_bsi_merged_heading_keeps_der_inside_developer(bsi_parser: BSIFrontpageParser):
    document = _docling_document(
        [
            "BSI-DSZ-CC-0153-1999 for Philips Smart Card Controller P8WE5032V0B from Philips Semiconductors "
            "Hamburg Unternehmensbereich der Philips GmbH"
        ]
    )

    items = bsi_parser.parse_structured(document)

    assert items[constants.TAG_CERT_ITEM] == "Philips Smart Card Controller P8WE5032V0B"
    assert items[constants.TAG_DEVELOPER] == "Philips Semiconductors Hamburg Unternehmensbereich der Philips GmbH"


@pytest.mark.parametrize(
    "blocks",
    [
        ["BSI-DSZ-CC-0886-2013", "for", "TCOS Passport Version 2.1", "from T-Systems International GmbH"],
        ["BSI-DSZ-CC-0886-2013", "zu", "TCOS Passport Version 2.1", "der T-Systems International GmbH"],
        ["BSI-DSZ-CC-0886-2013", "for TCOS Passport Version 2.1 from", "T-Systems International GmbH"],
        ["BSI-DSZ-CC-0886-2013", "TCOS Passport", "for Version 2.1", "from T-Systems International GmbH"],
        ["TCOS Passport", "BSI-DSZ-CC-0886-2013 for Version 2.1 from T-Systems International GmbH"],
    ],
    ids=["glued-from", "glued-der", "glued-for-and-trailing-from", "for-inside-product", "product-above-id"],
)
def test_bsi_structured_reordered_by_docling(bsi_parser: BSIFrontpageParser, blocks: list[str]):
    items = bsi_parser.parse_structured(_docling_document(blocks))

    assert items[constants.TAG_CERT_ITEM] == "TCOS Passport Version 2.1"
    assert items[constants.TAG_DEVELOPER] == "T-Systems International GmbH"


def test_bsi_developer_stops_at_letterhead(bsi_parser: BSIFrontpageParser):
    document = _docling_document(
        [
            "BSI-DSZ-CC-1248-2026",
            "for",
            "SUSE Linux Enterprise Server 15 SP4",
            "from",
            "SUSE Software Solutions Germany GmbH",
            "BSI - Bundesamt für Sicherheit in der Informationstechnik, Postfach 20 03 63, D-53133 Bonn",
            "Certification Report V1.0 CC-Zert-327 V5.53",
        ]
    )

    items = bsi_parser.parse_structured(document)

    assert items[constants.TAG_DEVELOPER] == "SUSE Software Solutions Germany GmbH"


def test_bsi_report_without_cert_id_yields_nothing(bsi_parser: BSIFrontpageParser, tmp_path: Path):
    # The portal files some ANSSI reports under DE
    anssi_report = tmp_path / "anssi_report.txt"
    anssi_report.write_text(
        "PREMIER MINISTRE\nRapport de certification ANSSI-CC-2012/10\nCarte IAS ECC v1.0.1\nParis, le 12 juin 2012\n",
        encoding="utf-8",
    )

    items = bsi_parser.parse(anssi_report)

    assert items == {}


@pytest.fixture(scope="module")
def anssi_parser() -> AnssiFrontpageParser:
    return AnssiFrontpageParser()


# Values are read off the cover pages. Like the other schemes' values, they lose a trailing ")" to the
# shared identity cleaning, so "(Référence X)" ends up as "(Référence X".
ANSSI_COVER_2000_EXPECTED = {
    constants.TAG_CERT_ID: "Rapport de certification 2000/14",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: (
        "Application GemVision Smart D/C masquée sur le composant ST19SF08AC (Référence ST19SF08AC/RMY"
    ),
    constants.TAG_REPORT_DATE: "Décembre 2000",
}

ANSSI_COVER_2002_EXPECTED = {
    constants.TAG_CERT_ID: "Rapport de certification 2002/25",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: "SAMSUNG S3CC9PB microcontroller (Référence S3CC9PBX01",
    constants.TAG_REPORT_DATE: "Décembre 2002",
}

# A courtesy translation without a date or signer
ANSSI_COVER_2003_EN_EXPECTED = {
    constants.TAG_CERT_ID: "Certification report 2003/12",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: (
        "ICitizen Tachograph : Tachograph card version 0.9.0 (reference : M256LFCHRON_SI_A5_05_01"
    ),
}

ANSSI_COVER_2004_EXPECTED = {
    constants.TAG_CERT_ID: "Rapport de certification 2004/36",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: "Micro-circuit ATMEL AT90SC6404R rev. I",
    constants.TAG_REPORT_DATE: "15 décembre 2004",
    constants.TAG_AUTHOR: "Henri Serres",
}

ANSSI_COVER_2007_EN_EXPECTED = {
    constants.TAG_CERT_ID: "DCSSI-2007/24",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: (
        "E-passport (MRTD) configuration of the Xaica-Alpha64K platform embedded on the "
        "ST19WR66I secure microcontroller"
    ),
    constants.TAG_REPORT_DATE: "14th of December 2007",
}

ANSSI_COVER_2012_EXPECTED = {
    constants.TAG_CERT_ID: "ANSSI-CC-2011/80",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: (
        "Mécanisme SAC de l'application eTravel EAC v1.3 chargée sur la carte à puce MultiApp V2 SAC (PACE) "
        "masquée sur le composant SLE66CLX1440PE m2091/a13"
    ),
    constants.TAG_REPORT_DATE: "7 février 2012",
    constants.TAG_AUTHOR: "Patrick Pailloux",
}

ANSSI_COVER_2019_EXPECTED = {
    constants.TAG_CERT_ID: "ANSSI-CC-2019/62",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: "P73N2M0B0.2C2/2C6 Version B0.2",
    constants.TAG_REPORT_DATE: "24 décembre 2019",
    constants.TAG_AUTHOR: "Guillaume POUPARD",
}

ANSSI_COVER_2022_EN_EXPECTED = {
    constants.TAG_CERT_ID: "ANSSI-CC 2022/05",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: (
        "Strong Customer Authentication for Apple Pay on iPhone with iPhone SE (2nd generation) running iOS 14.5.1 "
        "Version 18E212"
    ),
    constants.TAG_REPORT_DATE: "January 19th 2022",
}

ANSSI_COVER_2024_EXPECTED = {
    constants.TAG_CERT_ID: "ANSSI-CC-2024/04",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: "Trusted Platform Modules ST33KTPM2XSPI & ST33KTPM2X (TPM Firmware 9.257",
    constants.TAG_REPORT_DATE: "04 Avril 2024",
    constants.TAG_AUTHOR: "Vincent STRUBEL",
}

# A re-issue: the "Annule et remplace ..." note between the id and the product is not part of the product
ANSSI_COVER_2018_V2_EXPECTED = {
    constants.TAG_CERT_ID: "ANSSI-CC-2018/37v2",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: "eTravel 2.4 en configuration EAC BAC sur plateforme ID Motion V2.0",
    constants.TAG_REPORT_DATE: "7 juin 2022",
    constants.TAG_AUTHOR: "Guillaume POUPARD",
}

# Signed with DocuSign: the date is the stamp's, the signature an image
ANSSI_COVER_2025_DOCUSIGN_EXPECTED = {
    constants.TAG_CERT_ID: "ANSSI-CC-2020/24-R02",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: "ST33G1M2A1 including optional cryptographic library NesLib and optional library SFM (C05",
    constants.TAG_REPORT_DATE: "12/8/2025",
}

# An EUCC cover carries no ANSSI id, so the EUCC id is also the cert id
ANSSI_COVER_2026_EUCC_EXPECTED = {
    constants.TAG_CERT_ID: "EUCC-3090-2026-02",
    constants.TAG_EUCC_CERT_ID: "EUCC-3090-2026-02",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: (
        "CombICAO v3.1 on Cosmo X² (BAC and CA Configuration) (Applet Code Versions : ’20 38 21 FF’;Applet Internal "
        "Version : ’01 03 04 11’"
    ),
    constants.TAG_REPORT_DATE: "18/2/2026",
}

# Maintenance reports: the cert id is the report's own -Mnn id, not the "Certificat de référence"
ANSSI_MAINTENANCE_2016_EXPECTED = {
    constants.TAG_CERT_ID: "ANSSI-CC-2014/07-M01",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: (
        "Application eTravel EAC v2.0 sur la carte à puce fermée MultiApp V3 masquée sur le composant M7820 A11 "
        "(Version du patch : 7.0"
    ),
    constants.TAG_REPORT_DATE: "23 mai 2016",
    constants.TAG_AUTHOR: "Guillaume POUPARD",
}

# The id is broken over two lines ("ANSSI-CC-2010/01-" / "M03"); Docling glues it without the hyphen
ANSSI_MAINTENANCE_2013_EXPECTED = {
    constants.TAG_CERT_ID: "ANSSI-CC-2010/01-M03",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: "Microcontrôleurs sécurisés ST23YR48B et ST23YR80B",
    constants.TAG_REPORT_DATE: "26 février 2013",
    constants.TAG_AUTHOR: "Patrick Pailloux",
}

ANSSI_MAINTENANCE_2022_EXPECTED = {
    constants.TAG_CERT_ID: "ANSSI-CC-2017/22-M01",
    constants.TAG_CERT_LAB: "ANSSI",
    constants.TAG_CERT_ITEM: "IAS Classic V4.4 with MOC Server 1.1 on MultiApp V4",
    constants.TAG_REPORT_DATE: "21 octobre 2022",
    constants.TAG_AUTHOR: "Guillaume POUPARD",
}

ANSSI_REPORTS = [
    ("anssi_cover_2000", ANSSI_COVER_2000_EXPECTED),
    ("anssi_cover_2002", ANSSI_COVER_2002_EXPECTED),
    ("anssi_cover_2003_en", ANSSI_COVER_2003_EN_EXPECTED),
    ("anssi_cover_2004", ANSSI_COVER_2004_EXPECTED),
    ("anssi_cover_2007_en", ANSSI_COVER_2007_EN_EXPECTED),
    ("anssi_cover_2012", ANSSI_COVER_2012_EXPECTED),
    ("anssi_cover_2019", ANSSI_COVER_2019_EXPECTED),
    ("anssi_cover_2022_en", ANSSI_COVER_2022_EN_EXPECTED),
    ("anssi_cover_2024", ANSSI_COVER_2024_EXPECTED),
    ("anssi_cover_2018_v2", ANSSI_COVER_2018_V2_EXPECTED),
    ("anssi_cover_2025_docusign", ANSSI_COVER_2025_DOCUSIGN_EXPECTED),
    ("anssi_cover_2026_eucc", ANSSI_COVER_2026_EUCC_EXPECTED),
    ("anssi_maintenance_2016", ANSSI_MAINTENANCE_2016_EXPECTED),
    ("anssi_maintenance_2013", ANSSI_MAINTENANCE_2013_EXPECTED),
    ("anssi_maintenance_2022", ANSSI_MAINTENANCE_2022_EXPECTED),
]

# Where Docling itself loses something printed on the page
ANSSI_STRUCTURED_OVERRIDES = {
    # Docling drops the hyphen of a name broken over two lines ("Xaica-" / "Alpha64K")
    "anssi_cover_2007_en": {
        constants.TAG_CERT_ITEM: (
            "E-passport (MRTD) configuration of the XaicaAlpha64K platform embedded on the "
            "ST19WR66I secure microcontroller"
        ),
    },
    # Docling turns the typographic apostrophes into ASCII ones, which the identity cleaning then strips at the end
    "anssi_cover_2026_eucc": {
        constants.TAG_CERT_ITEM: (
            "CombICAO v3.1 on Cosmo X² (BAC and CA Configuration) (Applet Code Versions : '20 38 21 FF';Applet "
            "Internal Version : '01 03 04 11"
        ),
    },
}

ANSSI_STRUCTURED_REPORTS = [
    *[(name, expected | ANSSI_STRUCTURED_OVERRIDES.get(name, {})) for name, expected in ANSSI_REPORTS],
    # A scanned report: Docling finds no text on page one
    ("anssi_scan_2009", {constants.TAG_CERT_LAB: "ANSSI"}),
]


@pytest.mark.parametrize(("name", "expected"), ANSSI_REPORTS)
def test_anssi_text(anssi_parser: AnssiFrontpageParser, frontpage_dir: Path, name: str, expected: dict[str, str]):
    items = anssi_parser.parse(frontpage_dir / "pdftotext" / f"{name}.txt")

    assert items.pop(constants.TAG_PARSE_STRATEGY) == "text"
    assert items == expected


@pytest.mark.parametrize(("name", "expected"), ANSSI_STRUCTURED_REPORTS)
@pytest.mark.usefixtures("docling_converter")
def test_anssi_structured(anssi_parser: AnssiFrontpageParser, frontpage_dir: Path, name: str, expected: dict[str, str]):
    items = anssi_parser.parse(frontpage_dir / "docling" / f"{name}.txt", frontpage_dir / "docling" / f"{name}.json")

    assert items.pop(constants.TAG_PARSE_STRATEGY) == "structured"
    assert items == expected


def test_anssi_text_ocr_scan(anssi_parser: AnssiFrontpageParser, frontpage_dir: Path):
    # The pdftotext converter OCRs the scanned cover; the product is as OCR read it ("STDII I1" as "STDII 11")
    items = anssi_parser.parse(frontpage_dir / "pdftotext" / "anssi_scan_2009.txt")

    assert items[constants.TAG_CERT_LAB] == "ANSSI"
    assert items[constants.TAG_CERT_ID] == "DCSSI-2005/14-M13"
    assert items[constants.TAG_CERT_ITEM] == (
        "Digital Tachographs : SMARTACH ADR DC01 REMOTE AC921872 Ind B SMARTACH ADR TTES OPT REMOTE AC921874 Ind B "
        "SMARTACH STDII LIGHT REMOTE AC921873 Ind B SMARTACH STDII 11 REMOTE AC921892 Ind A "
        "SMARTACH STDII 13 REMOTE AC921889 Ind A SMARTACH ADR DCO1 AC921481 Ind E SMARTACH STDII F2 AC921775 Ind D "
        "SMARTACH STDII LIGHT AC921779 Ind D SMARTACH STDII 11 AC921526 Ind C SMARTACH STDII 12 AC921862 Ind A "
        "SMARTACH STDII LIGHT EL AC921863 Ind A"
    )


def _parse_anssi_page(parser: AnssiFrontpageParser, page: str | list[str]) -> dict:
    """A page given as text goes through the text parser, one given as blocks through the structured one."""
    if isinstance(page, str):
        return parser.parse_text(page.replace("\n", " "), page)
    return parser.parse_structured(_docling_document(page))


_ANSSI_SIGNER_LINES = [
    "Le directeur général de l’Agence nationale de la sécurité des systèmes d'information",
    "Vincent STRUBEL",
    "[ORIGINAL SIGNE]",
]


@pytest.mark.parametrize(
    "blocks",
    [
        [
            "PREMIER MINISTRE Agence nationale de la sécurité des systèmes d'information Rapport de certification",
            "ANSSI-CC-2024/04",
            "Trusted Platform Modules ST33KTPM2X",
            "Paris, le 04 Avril 2024",
            *_ANSSI_SIGNER_LINES,
        ],
        [
            "Agence nationale de la sécurité des systèmes d'information",
            "Rapport de certification ANSSI-CC-2024/04 Trusted Platform Modules ST33KTPM2X",
            "Paris, le 04 Avril 2024",
            *_ANSSI_SIGNER_LINES,
        ],
        [
            "Agence nationale de la sécurité des systèmes d'information Rapport de certification ANSSI-CC-2024/04 "
            "Trusted Platform Modules ST33KTPM2X",
            "Paris, le 04 Avril 2024",
            *_ANSSI_SIGNER_LINES,
        ],
        [
            "Agence nationale de la sécurité des systèmes d'information",
            "Rapport de certification ANSSI-CC-2024/04",
            "Trusted Platform Modules ST33KTPM2X",
            "Paris, le 04 Avril 2024",
            "Le directeur général de l'Agence nationale de la sécurité des systèmes d'information",
            "Vincent STRUBEL [ O R I G I N A L   S I G N E ]",
        ],
        [
            "Agence nationale de la sécurité des systèmes d'information",
            "Rapport de certification ANSSI-CC-2024/04",
            "Trusted Platform Modules ST33KTPM2X",
            "Paris, le 04 Avril 2024",
            *_ANSSI_SIGNER_LINES,
            "Secrétariat général de la défense et de la sécurité nationale",
        ],
    ],
    ids=[
        "agency-header-glued-to-title",
        "id-glued-to-product",
        "agency-header-title-id-product-in-one-block",
        "signer-glued-to-spaced-marker",
        "agency-header-after-signer",
    ],
)
def test_anssi_structured_merged_by_docling(anssi_parser: AnssiFrontpageParser, blocks: list[str]):
    items = anssi_parser.parse_structured(_docling_document(blocks))

    assert items[constants.TAG_CERT_ID] == "ANSSI-CC-2024/04"
    assert items[constants.TAG_CERT_ITEM] == "Trusted Platform Modules ST33KTPM2X"
    assert items[constants.TAG_REPORT_DATE] == "04 Avril 2024"
    assert items[constants.TAG_AUTHOR] == "Vincent STRUBEL"


@pytest.mark.parametrize(
    "page",
    [
        "Rapport de maintenance ANSSI-CC-2010/01-\nM03\nMicrocontrôleurs ST23YR48B\n"
        "Certificat de référence : ANSSI-CC-2010/01\nParis, le 26 février 2013\n",
        "Rapport de maintenance\nANSSI-CC-2010/01-\nM03\nMicrocontrôleurs ST23YR48B\n"
        "Certificat de référence : ANSSI-CC-2010/01\nParis, le 26 février 2013\n",
        [
            "Rapport de maintenance ANSSI-CC-2010/01- M03",
            "Microcontrôleurs ST23YR48B",
            "Certificat de référence : ANSSI-CC-2010/01",
            "Paris, le 26 février 2013",
        ],
        [
            "Rapport de maintenance ANSSI-CC-2010/01M03",
            "Microcontrôleurs ST23YR48B",
            "Certificat de référence : ANSSI-CC-2010/01",
            "Paris, le 26 février 2013",
        ],
    ],
    ids=["text-title-and-id", "text-id-alone", "docling-flattened", "docling-hyphen-dropped"],
)
def test_anssi_id_broken_across_lines(anssi_parser: AnssiFrontpageParser, page: str | list[str]):
    items = _parse_anssi_page(anssi_parser, page)

    assert items[constants.TAG_CERT_ID] == "ANSSI-CC-2010/01-M03"
    assert items[constants.TAG_CERT_ITEM] == "Microcontrôleurs ST23YR48B"


def test_anssi_page_without_cert_id(anssi_parser: AnssiFrontpageParser):
    page = "PREMIER MINISTRE\nRapport de certification\nAcme Card v1.0\nParis, le 3 mars 2015\n"

    items = _parse_anssi_page(anssi_parser, page)

    assert items[constants.TAG_CERT_LAB] == "ANSSI"
    assert constants.TAG_CERT_ID not in items
    assert constants.TAG_EUCC_CERT_ID not in items
    assert items[constants.TAG_REPORT_DATE] == "3 mars 2015"


def test_anssi_empty_page_yields_only_cert_lab(anssi_parser: AnssiFrontpageParser):
    assert _parse_anssi_page(anssi_parser, "\n") == {constants.TAG_CERT_LAB: "ANSSI"}
    assert _parse_anssi_page(anssi_parser, []) == {constants.TAG_CERT_LAB: "ANSSI"}


_ANSSI_PAGE_HEAD = "PREMIER MINISTRE\nRapport de certification ANSSI-CC-2016/20\nAcme Card v1.0\n"
_ANSSI_PAGE_DATE = (
    "Paris, le 3 mars 2016\nLe directeur général de l’agence nationale\nde la sécurité des systèmes d’information\n"
)


@pytest.mark.parametrize(
    ("signer_lines", "author"),
    [
        ("Guillaume PO U P A R D\n[ORIGINAL SIGNE]\n", "Guillaume POUPARD"),
        ("Guillaume PO U PAR D\n[ORIGINAL SIGNE]\n", "Guillaume POUPARD"),
        ("Emmanuel GE R M A IN\n[ORIGINAL SIGNE]\n", "Emmanuel GERMAIN"),
        ("Patrick Pailloux \n[ORIGINAL SIGNÉ]\n", "Patrick Pailloux"),
        ("[Original signé]\nGuillaume POUPARD\n", "Guillaume POUPARD"),
        # Ranks before the name (anssi-cc-2010_03-M02-fr, ANSSI-CC-2014_20, M-2007_18fr) are not part of it
        ("[ORIGINAL SIGNE]\nCapitaine de vaisseau Dominique RI B A N\n", "Dominique RIBAN"),
        ("[Original signé]\nContre-amiral Dominique RIBAN\n", "Dominique RIBAN"),
        (
            "Contre-amiral Michel Benedittini\ndirecteur adjoint de la direction centrale\n"
            "de la sécurité des systèmes d’information,\n[ORIGINAL SIGNE]\n",
            "Michel Benedittini",
        ),
        # No marker, the name follows "Signé :" (ANSSI-CC-2010-37-M01fr)
        ("Signé : Patrick Pailloux, Directeur général de l’ANSSI\n", "Patrick Pailloux"),
    ],
    ids=[
        "spaced",
        "partly-spaced",
        "spaced-other-signer",
        "trailing-space",
        "signer-below-marker",
        "rank-capitaine-de-vaisseau",
        "rank-contre-amiral",
        "rank-with-title-lines-before-marker",
        "signe-prefix-and-title-suffix",
    ],
)
def test_anssi_signer(anssi_parser: AnssiFrontpageParser, signer_lines: str, author: str):
    items = _parse_anssi_page(anssi_parser, _ANSSI_PAGE_HEAD + _ANSSI_PAGE_DATE + signer_lines)

    assert items[constants.TAG_AUTHOR] == author
    assert items[constants.TAG_CERT_ITEM] == "Acme Card v1.0"


@pytest.mark.parametrize(
    ("date_lines", "report_date"),
    [
        ("Paris, le 1er\noctobre 2010\n", "1er octobre 2010"),
        ("Paris, le 4 AVR 2012\n", "4 AVR 2012"),
        ("Paris, le 23 MAI 2023\n", "23 MAI 2023"),
        ("Décembre 2000\n", "Décembre 2000"),
        ("Paris, 14th\nof December 2007\n", "14th of December 2007"),
        ("Paris, January 19th 2022\n", "January 19th 2022"),
        (
            "Paris, le\nDocusign Envelope ID: A6B1349D-2CD7-4A2D-9E59-962714A41D78\n12/8/2025 | 10:47 CEST\n",
            "12/8/2025",
        ),
        ("Fait le 18 septembre 2020\n", "18 septembre 2020"),
    ],
    ids=[
        "ordinal-1er",
        "abbreviated-month",
        "upper-case-month",
        "month-year",
        "english-split",
        "english",
        "docusign",
        "fait-le",
    ],
)
def test_anssi_report_date(anssi_parser: AnssiFrontpageParser, date_lines: str, report_date: str):
    items = _parse_anssi_page(anssi_parser, _ANSSI_PAGE_HEAD + date_lines)

    assert items[constants.TAG_REPORT_DATE] == report_date
    assert items[constants.TAG_CERT_ITEM] == "Acme Card v1.0"


@pytest.mark.parametrize(
    "page",
    [
        "Rapport de certification\nANSSI-CC-2016/20v2\nAnnule et remplace le rapport de certification ANSSI-CC-2016/20 "
        "pour en\nréduire la portée\nAcme Card v1.0\nParis, le 3 mars 2016\n",
        "Rapport de maintenance\nANSSI-CC-2016/20-M01\nAcme Card v1.0\nCertificat de référence : ANSSI-CC-2016/20\n"
        "Paris, le 3 mars 2016\n",
        "Certification Report\nANSSI-CC-2016/20\nAcme Card v1.0\nCOURTESY TRANSLATION\n",
        "Certification report 2003/12\nAcme Card v1.0\nCourtesy Translation\n",
    ],
    ids=["annule-et-remplace", "certificat-de-reference", "courtesy-translation", "courtesy-translation-no-date"],
)
def test_anssi_product_excludes_notes(anssi_parser: AnssiFrontpageParser, page: str):
    assert _parse_anssi_page(anssi_parser, page)[constants.TAG_CERT_ITEM] == "Acme Card v1.0"


@pytest.mark.parametrize(
    "page",
    [
        "EUCC-3087-2026-0012\nAdministration ID BSI-DSZ-CC-1063-2020\nfor\nc-secure-ident, Version 2.0\nfrom\n"
        "c-trace GmbH\nBSI - Bundesamt für Sicherheit in der Informationstechnik, Postfach 20 03 63, D-53133 Bonn\n",
        "Certification Report\nAcme SecureCore\nSponsor and developer: Acme Systems, Inc.\n"
        "Report number: NSCIB-CC-2400099-01-CR\nDate: 1 January 2025\n",
    ],
    ids=["bsi", "nscib"],
)
def test_anssi_foreign_page_yields_no_anssi_id(anssi_parser: AnssiFrontpageParser, tmp_path: Path, page: str):
    report = tmp_path / "foreign.txt"
    report.write_text(page, encoding="utf-8")

    items = anssi_parser.parse(report)

    assert constants.TAG_CERT_ID not in items
    assert constants.TAG_EUCC_CERT_ID not in items


_ANSSI_T4_AGENCY_HEADER = (
    "Secrétariat général de la défense\net de la sécurité nationale\nAgence nationale de la sécurité\n"
    "des systèmes d’information\n"
    "5 1 b o u l e v a r d d e L a T o u r - M a u b o u r g - 7 5 7 0 0 P A R I S 0 7 S P - "
    "T é l 0 1 . 7 1 . 7 5 . 8 2 . 8 2\n"
)
_ANSSI_T3_AGENCY_HEADER = (
    "PREMIER MINISTRE\nSecrétariat général de la défense et de la sécurité nationale\n"
    "Agence nationale de la sécurité des systèmes d’information\n"
)

# Page ones of reports from the wider FR run, copied from their pdftotext output
ANSSI_WIDE_PAGES = [
    (
        # EUCC-ANSSI-2025_03_01fr: an EUCC id with the ANSSI name in it, no ANSSI-CC id
        _ANSSI_T4_AGENCY_HEADER + "Rapport de certification\nEUCC-ANSSI-2025-03-01\nST54J / ST54K\n(A07)\n"
        "Paris, le 31 mars 2025\nLe directeur général de l’Agence\nnationale de la sécurité des systèmes\n"
        "d’information\nVincent STRUBEL\n[ORIGINAL SIGNE]\n",
        {
            constants.TAG_CERT_ID: "EUCC-ANSSI-2025-03-01",
            constants.TAG_EUCC_CERT_ID: "EUCC-ANSSI-2025-03-01",
            constants.TAG_CERT_LAB: "ANSSI",
            constants.TAG_CERT_ITEM: "ST54J / ST54K (A07",
            constants.TAG_REPORT_DATE: "31 mars 2025",
            constants.TAG_AUTHOR: "Vincent STRUBEL",
        },
    ),
    (
        # anssi-cc-2021_20v2-m01: the version comes before the maintenance suffix
        _ANSSI_T4_AGENCY_HEADER + "Rapport de maintenance\nANSSI-CC-2021/20v2-M01\n"
        "ChipDoc v3.2 on JCOP 4 P71 in SSCD configuration\n(Version 3.2.0.52)\n"
        "Certificat de référence : ANSSI-CC-2021/20v2\nParis, le 28 septembre 2022\n"
        "Le directeur général de l’Agence nationale\nde la sécurité des systèmes d’information\n"
        "Guillaume POUPARD\n[ORIGINAL SIGNE]\n",
        {
            constants.TAG_CERT_ID: "ANSSI-CC-2021/20v2-M01",
            constants.TAG_CERT_LAB: "ANSSI",
            constants.TAG_CERT_ITEM: "ChipDoc v3.2 on JCOP 4 P71 in SSCD configuration (Version 3.2.0.52",
            constants.TAG_REPORT_DATE: "28 septembre 2022",
            constants.TAG_AUTHOR: "Guillaume POUPARD",
        },
    ),
    (
        # ANSSI-CC-2020_34: "Fait le" instead of "Paris, le"
        _ANSSI_T4_AGENCY_HEADER + "Rapport de certification\nANSSI-CC-2020/34\nPEGASUS\nMicrocontroller PEGASUS_CB_05\n"
        "Fait le 18 septembre 2020\nLe directeur général de l’Agence nationale de la\n"
        "sécurité des systèmes d'information\nGuillaume POUPARD\n[ORIGINAL SIGNE]\n",
        {
            constants.TAG_CERT_ID: "ANSSI-CC-2020/34",
            constants.TAG_CERT_LAB: "ANSSI",
            constants.TAG_CERT_ITEM: "PEGASUS Microcontroller PEGASUS_CB_05",
            constants.TAG_REPORT_DATE: "18 septembre 2020",
            constants.TAG_AUTHOR: "Guillaume POUPARD",
        },
    ),
    (
        # anssi-cc-2010_03-M02-fr: the signer's rank is not part of the name
        _ANSSI_T3_AGENCY_HEADER + "Rapport de maintenance ANSSI-CC-2010/03-M02\nMicrocontrôleurs sécurisés ST23YR18A\n"
        "Certificat de référence : ANSSI-CC-2010/03\nParis, le 29 aout 2012\n"
        "Le directeur général adjoint de l’agence nationale de la\nsécurité des systèmes d’information\n"
        "[ORIGINAL SIGNE]\nCapitaine de vaisseau Dominique RI B A N\n",
        {
            constants.TAG_CERT_ID: "ANSSI-CC-2010/03-M02",
            constants.TAG_CERT_LAB: "ANSSI",
            constants.TAG_CERT_ITEM: "Microcontrôleurs sécurisés ST23YR18A",
            constants.TAG_REPORT_DATE: "29 aout 2012",
            constants.TAG_AUTHOR: "Dominique RIBAN",
        },
    ),
    (
        # ANSSI-CC-2010-37-M01fr: an id broken over lines and a "Signé :" signer
        _ANSSI_T3_AGENCY_HEADER
        + "Rapport de maintenance ANSSI-CC-2010/37-\nM01\nCarte ID-One IAS-ECC v1.0.1 R1, version\n"
        "compatible RGS : applet (version 1121) chargée\nsur Cosmo v7.0-a (composant Atmel) en\n"
        "configuration Standard\nCertificat de référence : ANSSI-CC-2010/37\nParis, le 15 novembre 2010\n"
        "Le directeur général de l’agence nationale\nde la sécurité des systèmes d’information\n"
        "Signé : Patrick Pailloux, Directeur général de l’ANSSI\n",
        {
            constants.TAG_CERT_ID: "ANSSI-CC-2010/37-M01",
            constants.TAG_CERT_LAB: "ANSSI",
            constants.TAG_CERT_ITEM: (
                "Carte ID-One IAS-ECC v1.0.1 R1, version compatible RGS : applet (version 1121) chargée sur "
                "Cosmo v7.0-a (composant Atmel) en configuration Standard"
            ),
            constants.TAG_REPORT_DATE: "15 novembre 2010",
            constants.TAG_AUTHOR: "Patrick Pailloux",
        },
    ),
]


@pytest.mark.parametrize(
    ("page", "expected"), ANSSI_WIDE_PAGES, ids=["eucc-anssi", "v2-m01", "fait-le", "rank", "signe"]
)
@pytest.mark.parametrize("layout", ["lines", "blocks"])
def test_anssi_wide_pages(anssi_parser: AnssiFrontpageParser, page: str, expected: dict[str, str], layout: str):
    items = _parse_anssi_page(anssi_parser, page if layout == "lines" else page.splitlines())

    assert items == expected


def test_anssi_eucc_anssi_id_is_not_read_as_an_anssi_id(anssi_parser: AnssiFrontpageParser):
    items = _parse_anssi_page(anssi_parser, ANSSI_WIDE_PAGES[0][0])

    assert "ANSSI-2025-03" not in str(items).replace("EUCC-ANSSI-2025-03-01", "")


@pytest.mark.parametrize("layout", ["lines", "blocks"])
def test_anssi_wrapped_reissue_note(anssi_parser: AnssiFrontpageParser, layout: str):
    page = (
        "Rapport de certification\nANSSI-CC-2018/37v2\nAnnule et remplace le rapport de certification\n"
        "ANSSI-CC-2018/37 du 12 juin 2019\neTravel 2.4\nParis, le 7 juin 2022\n"
    )

    items = _parse_anssi_page(anssi_parser, page if layout == "lines" else page.splitlines())

    assert items[constants.TAG_CERT_ID] == "ANSSI-CC-2018/37v2"
    assert items[constants.TAG_CERT_ITEM] == "eTravel 2.4"


@pytest.mark.parametrize("layout", ["lines", "blocks"])
def test_anssi_product_resembling_an_id_fragment_is_kept(anssi_parser: AnssiFrontpageParser, layout: str):
    page = "Rapport de certification\nANSSI-CC-2016/20\nTPM 2.0 v1/12M10\nParis, le 3 mars 2016\n"

    items = _parse_anssi_page(anssi_parser, page if layout == "lines" else page.splitlines())

    assert items[constants.TAG_CERT_ID] == "ANSSI-CC-2016/20"
    assert items[constants.TAG_CERT_ITEM] == "TPM 2.0 v1/12M10"

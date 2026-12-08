from __future__ import annotations

import re
import time
from pathlib import Path
from urllib.parse import unquote_plus, urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from tqdm import tqdm

from sec_certs import constants
from sec_certs.converter import PDFConverter
from sec_certs.dataset.auxiliary_dataset_handling import (
    AuxiliaryDatasetHandler,
    CCSchemeDatasetHandler,
    CPEDatasetHandler,
    CPEMatchDictHandler,
    CVEDatasetHandler,
    ProcessingMode,
    ProtectionProfileDatasetHandler,
)
from sec_certs.dataset.cc_eucc_common import (
    compute_heuristics_body,
    convert_all_pdfs_body,
    extract_all_data,
)
from sec_certs.dataset.dataset import Dataset, logger
from sec_certs.sample.eucc import EUCCCertificate
from sec_certs.serialization.json import ComplexSerializableType, only_backed, serialize
from sec_certs.utils import helpers
from sec_certs.utils.profiling import staged

BASE_HEADERS = {"User-Agent": "sec-certs.org"}

SESSION = requests.Session()
SESSION.headers.update(BASE_HEADERS)


def _get(url: str) -> requests.Response:
    """
    GET with 3 retries on 429, 5xx and network errors, waiting 10, 30 and 60 s.
    """
    waits = (5, 15, 30)
    attempt = 0
    while True:
        try:
            resp = SESSION.get(url, timeout=60)
            resp.raise_for_status()
            return resp
        except requests.RequestException as e:
            logger.warning(f"Attempt {attempt + 1} of {len(waits) + 1} for {url} failed: {e}")
            retryable = e.response is None or e.response.status_code in (429, 500, 502, 503, 504)
            if not retryable or attempt > len(waits):
                raise
            time.sleep(waits[attempt])
            attempt += 1


class EUCCDataset(Dataset[EUCCCertificate], ComplexSerializableType):
    """
    Class that holds :class:`sec_certs.sample.eucc.EUCCCertificate` samples.

    Serializable into json, pandas, dictionary. Conveys basic certificate manipulations
    and dataset transformations. Many private methods that perform internal operations, feel free to exploit them.

    The dataset directory looks like this:

        ├── auxiliary_datasets
        │   ├── cpe_dataset.json
        │   ├── cve_dataset.json
        │   ├── cpe_match.json
        │   ├── cc_scheme.json
        │   ├── protection_profiles
        │   │   ├── reports
        │   │   │   ├── pdf
        │   │   │   ├── txt
        │   │   │   └── json
        │   │   ├── pps
        │   │   │   ├── pdf
        │   │   │   ├── txt
        │   │   │   └── json
        │   │   └── dataset.json
        ├── certs
        │   ├── reports
        │   │   ├── pdf
        │   │   ├── txt
        │   │   └── json
        │   ├── targets
        │   │   ├── pdf
        │   │   ├── txt
        │   │   └── json
        │   └── certificates
        │       ├── pdf
        │       ├── txt
        │       └── json
        └── dataset.json
    """

    _metadata_key_map = {
        "Certificate ID": "certificate_id",
        "Name of Product": "product_name",
        "Type of Product": "product_type",
        "Version of Product": "product_version",
        "Name of the Holder": "holder_name",
        "Address of the Holder": "holder_address",
        "Contact Information of the Holder": "holder_contact",
        "Website Holder of Certificate with Supplementary Cybersecurity Information": "holder_website",
        "Name of the certification body that issued the certificate": "certification_body",
        "NANDO ID of the CB": "nando_id",
        "Address of the certification body that issued the certificate": "certification_body_address",
        "Contact information of the certification body that issued the certificate": "certification_body_contact",
        "Name of the ITSEF which performed the evaluation": "itsef",
        "Responsible NCCA": "responsible_ncca",
        "Scheme": "scheme",
        "Reference to the certification report associated with the certificate referred to in Annex V": "report_reference",
        "Assurance Level": "assurance_level",
        "CC Version": "cc_version",
        "CEM Version": "cem_version",
        "AVA_VAN Level": "ava_van_level",
        "Package": "package",
        "Protection Profile": "protection_profile",
        "Year of Issuance": "issuance_year",
        "Month of Issuance": "issuance_month",
        "Date of Issuance": "issuance_date_full",
        "Certificate issue date": "issuance_date_full",
        "ID of the Certificate": "certificate_yearly_number",
        "Modification/ Reassurance plus the ID": "modification_or_reassurance",
        "Period of validity of the certificate": "validity_period_years",
    }

    def __init__(
        self,
        certs: dict[str, EUCCCertificate] | None = None,
        root_dir: str | Path | None = None,
        name: str | None = None,
        description: str = "",
        state: Dataset.DatasetInternalState | None = None,
        aux_handlers: dict[type[AuxiliaryDatasetHandler], AuxiliaryDatasetHandler] | None = None,
    ):
        super().__init__(certs, root_dir, name, description, state, aux_handlers)
        if aux_handlers is None:
            self.aux_handlers = {
                CPEDatasetHandler: CPEDatasetHandler(self.auxiliary_datasets_dir if self.is_backed else None),
                CVEDatasetHandler: CVEDatasetHandler(self.auxiliary_datasets_dir if self.is_backed else None),
                CPEMatchDictHandler: CPEMatchDictHandler(self.auxiliary_datasets_dir if self.is_backed else None),
                CCSchemeDatasetHandler: CCSchemeDatasetHandler(self.auxiliary_datasets_dir if self.is_backed else None),
                ProtectionProfileDatasetHandler: ProtectionProfileDatasetHandler(
                    self.auxiliary_datasets_dir if self.is_backed else None
                ),
            }

    @property
    @only_backed(throw=False)
    def reports_dir(self) -> Path:
        """
        Returns directory that holds files associated with certification reports
        """
        return self.certs_dir / "reports"

    @property
    @only_backed(throw=False)
    def reports_pdf_dir(self) -> Path:
        """
        Returns directory that holds PDFs associated with certification reports
        """
        return self.reports_dir / "pdf"

    @property
    @only_backed(throw=False)
    def reports_txt_dir(self) -> Path:
        """
        Returns directory that holds TXTs associated with certification reports
        """
        return self.reports_dir / "txt"

    @property
    @only_backed(throw=False)
    def reports_json_dir(self) -> Path:
        """
        Returns directory that holds JSONs associated with certification reports
        """
        return self.reports_dir / "json"

    @property
    @only_backed(throw=False)
    def targets_dir(self) -> Path:
        """
        Returns directory that holds files associated with security targets
        """
        return self.certs_dir / "targets"

    @property
    @only_backed(throw=False)
    def targets_pdf_dir(self) -> Path:
        """
        Returns directory that holds PDFs associated with security targets
        """
        return self.targets_dir / "pdf"

    @property
    @only_backed(throw=False)
    def targets_txt_dir(self) -> Path:
        """
        Returns directory that holds TXTs associated with security targets
        """
        return self.targets_dir / "txt"

    @property
    @only_backed(throw=False)
    def targets_json_dir(self) -> Path:
        """
        Returns directory that holds JSONs associated with certification targets
        """
        return self.targets_dir / "json"

    @property
    @only_backed(throw=False)
    def certificates_dir(self) -> Path:
        """
        Returns directory that holds files associated with the certificates
        """
        return self.certs_dir / "certificates"

    @property
    @only_backed(throw=False)
    def certificates_pdf_dir(self) -> Path:
        """
        Returns directory that holds PDFs associated with certificates
        """
        return self.certificates_dir / "pdf"

    @property
    @only_backed(throw=False)
    def certificates_txt_dir(self) -> Path:
        """
        Returns directory that holds TXTs associated with certificates
        """
        return self.certificates_dir / "txt"

    @property
    @only_backed(throw=False)
    def certificates_json_dir(self) -> Path:
        """
        Returns directory that holds JSONs associated with certification certificates
        """
        return self.certificates_dir / "json"

    def _get_soup(self, url: str) -> BeautifulSoup:
        """
        Fetch a URL and return a BeautifulSoup object.
        """
        return BeautifulSoup(_get(url).content, "html.parser")

    def _download_certificates_links(self) -> list[str]:
        """
        Walks all pages of the EUCC listing and returns the URLs of the certificate pages.
        Fails if a page can't be fetched, or if the number of links differs from the count the listing shows.
        """
        current_page = constants.EUCC_BASE_URL
        soup = self._get_soup(current_page)

        match = re.search(r"EU Cybersecurity Certificates\s*\((\d+)\)", soup.get_text(" "))
        if not match:
            raise ValueError(f"No certificate count found on {current_page}")
        total = int(match.group(1))

        links: list[str] = []
        while True:
            for anchor in soup.select("article.ecl-card .ecl-content-block__title a[href]"):
                links.append(urljoin(current_page, str(anchor["href"])))

            next_page = soup.select_one("nav.ecl-pagination li.ecl-pagination__item--next a[href]")
            if not next_page:
                break
            time.sleep(7)

            current_page = urljoin(current_page, str(next_page["href"]))
            soup = self._get_soup(current_page)

        if len(links) != total:
            raise ValueError(f"The EUCC listing shows {total} certificates, but {len(links)} links were found.")

        return links

    def _extract_product_description(self, cert_soup: BeautifulSoup) -> str:
        """
        Locates the product description by finding the specific ewcms-page-section
        and extracting text from the second 'ecl' div.
        """
        paragraphs = cert_soup.select(".ewcms-page-section .ecl-container p")
        if paragraphs:
            return " ".join(p.get_text(" ", strip=True) for p in paragraphs)
        return ""

    def _parse_page_metadata(self, cert_soup: BeautifulSoup) -> dict[str, str]:
        """
        Extract key-value metadata pairs from a certificate details page
        """
        table = cert_soup.select_one("div.ecl div.ecl-table-responsive table.ecl-table")

        if not table:
            return {}

        metadata: dict[str, str] = {}

        for row in table.select("tr"):
            header = row.find("th")
            cell = row.find("td")

            if not header or not cell:
                continue

            raw_key = header.get_text(strip=True)
            raw_value = cell.get_text(separator=" ", strip=True)
            clean_key = raw_key.strip().rstrip(":")
            mapped_key = self._metadata_key_map.get(clean_key)

            if not mapped_key:
                continue

            metadata[mapped_key] = raw_value

        metadata["product_description"] = self._extract_product_description(cert_soup)

        return metadata

    def _parse_certificate_document_urls(self, cert_soup: BeautifulSoup, page_url: str) -> dict[str, str]:
        """
        Extract URLs of certificate-related documents from a certificate detail page.

        Supported documents include the certificate, security target, and certification report.
        Files in other sections, and every file after the first in a section, are logged as not recognized.
        Supported documents that the page doesn't have are logged as missing.
        """
        document_urls: dict[str, str] = {}
        document_type_map = {
            "Certificate": "certificate",
            "Security Target": "security_target",
            "Certification Report": "certificate_report",
        }
        not_recognized: list[str] = []

        documents_heading = cert_soup.select_one('h2:-soup-contains("Certification Documents")')
        if not documents_heading:
            logger.error(f"{page_url}: no Certification Documents section")
            return {}

        for section in documents_heading.find_next_siblings("div"):
            section_heading = section.select_one(":scope > div > div")
            label = section_heading.get_text(strip=True) if section_heading else "?"
            key = document_type_map.get(label)

            for i, file in enumerate(section.select("div.ecl-file")):
                download = file.select_one("a.ecl-file__download[href]")
                if key and i == 0 and download:
                    document_urls[key] = urljoin(page_url, str(download["href"]))
                    continue

                title = file.select_one(".ecl-file__title")
                not_recognized.append(f"{label}: {title.get_text(strip=True) if title else '?'}")

        if not_recognized:
            logger.warning(f"{page_url}: documents not recognized:\n  " + "\n  ".join(not_recognized))

        missing = [label for label, key in document_type_map.items() if key not in document_urls]
        if missing:
            logger.warning(f"{page_url}: documents missing: {', '.join(missing)}")

        return document_urls

    def _download_page_metadata(self, links: list[str]) -> dict[str, EUCCCertificate]:
        """
        Iterates over EUCC certificate detail page URLs, downloads and parses their content,
        extracts certificate metadata and document links, and returns a dictionary mapping
        certificate digests to EUCCCertificate objects.
        """
        certificates: dict[str, EUCCCertificate] = {}

        for link in links:
            soup = self._get_soup(link)

            metadata = self._parse_page_metadata(soup)
            document_urls = self._parse_certificate_document_urls(soup, link)
            certificate_id = metadata.get("certificate_id")
            if not certificate_id:
                raise ValueError(f"No certificate ID found on {link}")

            cert = EUCCCertificate._from_metadata_dict(certificate_id, metadata, document_urls)
            certificates[cert.dgst] = cert

            time.sleep(7)

        return certificates

    def _download_metadata(self) -> None:
        """
        Downloads certificate metadata from the ENISA EUCC page and populates the dataset.
        """
        links = self._download_certificates_links()

        logger.info("Downloading certificates metadata.")

        self.certs = self._download_page_metadata(links)

    @serialize
    @staged(logger, "Downloading and processing metadata from ENISA EUCC page.")
    @only_backed()
    def get_certs_from_web(self, to_download: bool = True, carry_processing_results: bool = False) -> None:
        """
        Downloads certificate metadata from the ENISA website, parses the downloaded files, and constructs EUCC objects to
        populate the dataset.

        :param bool to_download: If fresh data shall be downloaded (or existing files utilized), defaults to True
        :param bool carry_processing_results: If the dataset already holds certificates, carry their
            already computed processing results over onto the freshly scraped certificates. So only certificates that are new,
            changed or if files for them are missing can get reprocessed,
            not the whole dataset. Defaults to False.
        """

        old_certs = self.certs
        if to_download is True:
            self._download_metadata()

        logger.info(f"The resulting dataset has {len(self)} certificates.")

        self.root_dir.mkdir(parents=True, exist_ok=True)
        if carry_processing_results:
            # Reconciling the carried results sets the local paths already.
            self._carry_processing_results(old_certs)
        else:
            self._set_local_paths()
        self.state.meta_sources_parsed = True

    def process_auxiliary_datasets(
        self, mode: ProcessingMode = ProcessingMode.LOAD, skip_schemes: bool = False, **kwargs
    ) -> None:
        if CCSchemeDatasetHandler in self.aux_handlers:
            self.aux_handlers[CCSchemeDatasetHandler].only_schemes = {x.scheme for x in self}  # type: ignore

        if skip_schemes:
            self.aux_handlers[CCSchemeDatasetHandler].only_schemes = {}  # type: ignore
        super().process_auxiliary_datasets(mode, **kwargs)

    def _set_local_paths(self):
        super()._set_local_paths()
        if self.root_dir is None:
            return

        for cert in self:
            cert.set_local_paths(
                self.reports_pdf_dir,
                self.targets_pdf_dir,
                self.certificates_pdf_dir,
                self.reports_txt_dir,
                self.targets_txt_dir,
                self.certificates_txt_dir,
                self.reports_json_dir,
                self.targets_json_dir,
                self.certificates_json_dir,
            )

    def _download_all_artifacts_body(self, fresh: bool = True) -> None:
        """
        Downloads the reports, security targets and certificates one at a time, pausing between requests
        to stay under ENISA's rate limit. Documents without a link are skipped.
        """
        for cert in tqdm(self, desc="Downloading EUCC PDFs"):
            for doc in ("report", "st", "cert"):
                link = getattr(cert, f"{doc}_link")
                doc_state = getattr(cert.state, doc)
                if not link or not doc_state.is_ok_to_download(fresh):
                    continue

                try:
                    resp = _get(link)
                except requests.RequestException as e:
                    logger.error(f"Cert dgst: {cert.dgst} failed to download {doc} from {link}: {e}")
                    doc_state.download_ok = False
                else:
                    doc_state.source_path.parent.mkdir(parents=True, exist_ok=True)

                    tmp = doc_state.source_path.with_name(f"{doc_state.source_path.name}.tmp")
                    tmp.write_bytes(resp.content)
                    tmp.replace(doc_state.source_path)
                    doc_state.download_ok = True

                    source_hash = helpers.get_sha256_filepath(doc_state.source_path)
                    if source_hash != doc_state.source_hash:
                        doc_state.reset_conversion()
                    doc_state.source_hash = source_hash

                    setattr(cert.pdf_data, f"{doc}_filename", unquote_plus(urlparse(link).path.split("/")[-1]))

                time.sleep(7)

    def _convert_all_pdfs_body(self, converter_cls: type[PDFConverter], fresh: bool = True) -> None:
        convert_all_pdfs_body(self, converter_cls, fresh)

    @only_backed()
    def extract_data(self, fresh: bool = True) -> None:
        logger.info("Extracting various data from certification artifacts.")
        extract_all_data(self, fresh)

    def _compute_heuristics_body(self, skip_schemes: bool = False) -> None:
        compute_heuristics_body(self, skip_schemes)

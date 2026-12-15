"""Parsing of the SESIP certificate index from TrustCB"""

from __future__ import annotations

import logging
import re
import shutil
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Final

import requests
from bs4 import BeautifulSoup, Tag

from sec_certs.configuration import config
from sec_certs.constants import SESIP_INDEX_URL
from sec_certs.dataset.auxiliary_dataset_handling import AuxiliaryDatasetHandler, SESIPProfileDatasetHandler
from sec_certs.dataset.dataset import Dataset
from sec_certs.document.utils import get_view_cls
from sec_certs.sample.sesip import SESIPCertificate
from sec_certs.serialization.json import ComplexSerializableType, only_backed, serialize
from sec_certs.utils import helpers
from sec_certs.utils import parallel_processing as cert_processing
from sec_certs.utils.helpers import get_first_16_bytes_sha256
from sec_certs.utils.profiling import staged

if TYPE_CHECKING:
    from sec_certs.converter import PDFConverter

logger = logging.getLogger(__name__)


class SESIPDataset(Dataset[SESIPCertificate], ComplexSerializableType):
    """Dataset of SESIP certificates by TrustCB"""

    INDEX_HTML: Final[str] = "sesip_certificates.html"
    CERT_REVISION_RE: Final = re.compile(r"^(SESIP-\d{7})-(\d{2})(?:\.\d+)?$")

    @staticmethod
    def _parse_index_table(page: str) -> list[dict[str, str]]:  # noqa: C901
        """
        Parses the TrustCB index table into one dict per certificate, keyed by the
        field names that SESIPCertificate.IndexData expects.
        """
        column_headers = {
            "Cert. ID": "cert_id",
            "Issue Date": "issue_date",
            "Product": "product",
            "Developer": "developer",
            "Evaluator": "evaluator",
            "Compliance": "assurance_level",
            "Standard": "standard",
            "Status": "status",
            "Cert": "cert_link",
            "ST": "st_link",
        }
        # the only columns whose value is a link; everything else is read as text
        link_fields = frozenset({"cert_link", "st_link"})
        whitespace_re = re.compile(r"\s+")

        def cell_text(cell: Tag) -> str:
            # <br> separates words inside a cell
            return whitespace_re.sub(" ", cell.get_text(" ")).strip()

        def cell_value(cell: Tag, field: str) -> str:
            if field not in link_fields:
                return cell_text(cell)
            link = cell.find("a", href=True)
            if not isinstance(link, Tag):
                return ""
            href = str(link["href"])
            if "/download/" not in href:
                logger.warning(f"Ignoring non-document {field}: {href}")
                return ""
            return href

        table = BeautifulSoup(page, "html5lib").select_one("table.wpDataTable")
        if not table:
            raise ValueError("no wpDataTable element found on the page")

        headers = [cell_text(th) for th in table.select("thead th")]
        unknown = set(headers) - set(column_headers)
        missing = set(column_headers) - set(headers)
        if unknown or missing:
            raise ValueError(f"unexpected columns (extra={sorted(unknown)}, missing={sorted(missing)})")
        fields = [column_headers[h] for h in headers]

        body = table.find("tbody")
        if not isinstance(body, Tag):
            raise ValueError("table has no tbody")

        rows = []
        for row in body.select("tr"):
            cells = row.find_all("td")
            if len(cells) != len(fields):
                logger.warning(f"Skipping a row with {len(cells)} cells, expected {len(fields)}")
                continue
            rows.append({field: cell_value(cell, field) for field, cell in zip(fields, cells)})
        return rows

    @property
    @only_backed(throw=False)
    def cert_dir(self) -> Path:
        return self.certs_dir / "cert"

    @property
    @only_backed(throw=False)
    def st_dir(self) -> Path:
        return self.certs_dir / "st"

    @property
    @only_backed(throw=False)
    def cert_pdf_dir(self) -> Path:
        return self.cert_dir / "pdf"

    @property
    @only_backed(throw=False)
    def cert_txt_dir(self) -> Path:
        return self.cert_dir / "txt"

    @property
    @only_backed(throw=False)
    def cert_json_dir(self) -> Path:
        return self.cert_dir / "json"

    @property
    @only_backed(throw=False)
    def st_pdf_dir(self) -> Path:
        return self.st_dir / "pdf"

    @property
    @only_backed(throw=False)
    def st_txt_dir(self) -> Path:
        return self.st_dir / "txt"

    @property
    @only_backed(throw=False)
    def st_json_dir(self) -> Path:
        return self.st_dir / "json"

    @property
    @only_backed(throw=False)
    def index_path(self) -> Path:
        return self.web_dir / self.INDEX_HTML

    def __init__(
        self,
        certs: dict[str, SESIPCertificate] | None = None,
        root_dir: str | Path | None = None,
        name: str | None = None,
        description: str = "",
        state: Dataset.DatasetInternalState | None = None,
        aux_handlers: dict[type[AuxiliaryDatasetHandler], AuxiliaryDatasetHandler] | None = None,
    ):
        super().__init__(certs, root_dir, name, description, state, aux_handlers)
        if aux_handlers is None:
            self.aux_handlers = {
                SESIPProfileDatasetHandler: SESIPProfileDatasetHandler(
                    self.auxiliary_datasets_dir if self.is_backed else None
                ),
            }

    def __getitem__(self, item: str) -> SESIPCertificate:
        try:
            return super().__getitem__(item)
        except KeyError:
            pass
        try:
            return super().__getitem__(get_first_16_bytes_sha256(item.upper()))
        except KeyError:
            raise KeyError(item) from None

    def _set_local_paths(self) -> None:
        super()._set_local_paths()
        if self.root_dir is None:
            return
        for cert in self:
            cert.set_local_paths(self.cert_dir, self.st_dir)

    def _download_index(self) -> None:
        logger.info(f"Downloading the SESIP certificate index from {SESIP_INDEX_URL}")
        if helpers.download_file(SESIP_INDEX_URL, self.index_path) != requests.codes.ok:
            raise ValueError(f"Could not download the SESIP index from {SESIP_INDEX_URL}")

    def _get_all_certs_from_index(self) -> list[SESIPCertificate]:
        rows = self._parse_index_table(self.index_path.read_text(encoding="utf-8"))
        certs = []
        for row in rows:
            try:
                certs.append(SESIPCertificate.from_index_row(row))
            except ValueError as e:
                logger.warning(f"Skipping a row that failed to parse: {e}")
        return certs

    @serialize
    @staged(logger, "Downloading and processing certificates.")
    @only_backed()
    def get_certs_from_web(
        self, to_download: bool = True, keep_metadata: bool = True, carry_processing_results: bool = False
    ) -> None:
        self.web_dir.mkdir(parents=True, exist_ok=True)

        if to_download:
            self._download_index()
        if not self.index_path.exists():
            raise ValueError(f"No index at {self.index_path}, run with to_download=True first")

        old_certs = self.certs
        self.certs = {x.dgst: x for x in self._get_all_certs_from_index()}
        logger.info(f"Dataset contains {len(self)} certificates")

        if not keep_metadata:
            shutil.rmtree(self.web_dir)

        if carry_processing_results:
            self._carry_processing_results(old_certs)
        else:
            self._set_local_paths()
        self.state.meta_sources_parsed = True

    @staged(logger, "Downloading certs and STs")
    def _download_all_artifacts_body(self, fresh: bool = True) -> None:
        for folder in (self.cert_dir, self.st_dir):
            (folder / "pdf").mkdir(parents=True, exist_ok=True)

        certs_to_process = [
            x
            for x in self
            if (x.index_data.cert_link and x.state.cert.is_ok_to_download(fresh))
            or (x.has_separate_st and x.state.st.is_ok_to_download(fresh))
        ]
        if not certs_to_process:
            return
        if not fresh:
            logger.info(f"Downloading artifacts of {len(certs_to_process)} certificates for which download failed")

        cert_processing.process_parallel(
            SESIPCertificate.download_artifacts,
            certs_to_process,
            kwargs={"fresh": fresh},
            progress_bar_desc="Downloading PDFs",
        )

    @staged(logger, "Converting PDFs of certs and STs")
    def _convert_all_pdfs_body(self, converter: type[PDFConverter], fresh: bool = True) -> None:
        for folder in (self.cert_dir, self.st_dir):
            (folder / "txt").mkdir(parents=True, exist_ok=True)
            (folder / "json").mkdir(parents=True, exist_ok=True)

        certs_to_process = [
            x for x in self if x.state.cert.is_ok_to_convert(fresh) or x.state.st.is_ok_to_convert(fresh)
        ]
        if not certs_to_process:
            logger.info("No PDFs need conversion")
            return
        if not fresh:
            logger.info(f"Converting PDFs of {len(certs_to_process)} certificates where conversion failed")

        processed = cert_processing.process_parallel_with_instance(
            converter,
            (),
            partial(SESIPCertificate.convert_documents, fresh=fresh),
            certs_to_process,
            config.pdf_conversion_workers,
            config.pdf_conversion_max_chunk_size,
            progress_bar_desc="Converting PDFs",
        )
        self.update_with_certs(processed)

    @only_backed()
    def extract_data(self, fresh: bool = True) -> None:
        dgsts = set()
        for cert in self:
            docs = [doc for doc in (cert.state.cert, cert.state.st) if doc.is_ok_to_extract(fresh)]
            for doc in docs:
                doc.extract_ok = True
            if docs:
                dgsts.add(cert.dgst)
        if not dgsts:
            logger.info("No documents need extraction")
            return

        self._extract_metadata(dgsts)
        self._extract_frontpages(dgsts)
        self._extract_keywords(dgsts)
        self._extract_st_sections(dgsts)

    @staged(logger, "Extracting PDF metadata of certs and STs")
    def _extract_metadata(self, dgsts: set[str]) -> None:
        processed = cert_processing.process_parallel(
            SESIPCertificate.extract_documents_metadata,
            [self[dgst] for dgst in dgsts],
            use_threading=False,
            progress_bar_desc="Extracting PDF metadata",
        )
        self.update_with_certs(processed)

    @staged(logger, "Extracting frontpages of certs")
    def _extract_frontpages(self, dgsts: set[str]) -> None:
        processed = cert_processing.process_parallel(
            SESIPCertificate.extract_cert_frontpage,
            [self[dgst] for dgst in dgsts],
            use_threading=False,
            progress_bar_desc="Extracting cert frontpages",
        )
        self.update_with_certs(processed)

    @staged(logger, "Extracting keywords of STs")
    def _extract_keywords(self, dgsts: set[str]) -> None:
        processed = cert_processing.process_parallel(
            SESIPCertificate.extract_st_keywords,
            [self[dgst] for dgst in dgsts],
            use_threading=False,
            progress_bar_desc="Extracting ST keywords",
        )
        self.update_with_certs(processed)

    @staged(logger, "Extracting template sections of STs")
    def _extract_st_sections(self, dgsts: set[str]) -> None:
        if not get_view_cls().supports_structure:
            logger.warning(f"Skipping ST sections: the {config.pdf_converter} converter gives no document structure")
            for dgst in dgsts:
                if self[dgst].state.st.is_ok_to_extract():
                    self[dgst].pdf_data.st_sections = self[dgst].pdf_data.st_claimed_sfrs = None
            return
        processed = cert_processing.process_parallel(
            SESIPCertificate.extract_st_sections,
            [self[dgst] for dgst in dgsts],
            use_threading=False,
            progress_bar_desc="Extracting ST sections",
        )
        self.update_with_certs(processed)

    @staged(logger, "Computing heuristics of SESIP certificates")
    def _compute_heuristics_body(self) -> None:
        catalog = self.aux_handlers[SESIPProfileDatasetHandler].dset
        for cert in self:
            cert.compute_heuristics_cert_lab()
            cert.compute_heuristics_status()
            cert.compute_heuristics_sesip_profiles(catalog)
            cert.compute_heuristics_psa_profile_levels(catalog)
        self._compute_cert_versions()

    # won't be used at production for now
    def _compute_cert_versions(self) -> None:
        revisions: dict[str, list[tuple[int, str]]] = {}
        for cert in self:
            if m := self.CERT_REVISION_RE.match(cert.cert_id):
                revisions.setdefault(m.group(1), []).append((int(m.group(2)), cert.cert_id))
        for cert in self:
            m = self.CERT_REVISION_RE.match(cert.cert_id)
            own, group = (int(m.group(2)), revisions[m.group(1)]) if m else (0, [])
            cert.heuristics.prev_certificates = sorted(cid for rev, cid in group if rev < own)
            cert.heuristics.next_certificates = sorted(cid for rev, cid in group if rev > own)

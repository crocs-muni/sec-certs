from datetime import datetime

from flask import current_app
from sec_certs.dataset.sesip import SESIPDataset
from tantivy import Document

from .. import runtime_config
from ..common.tasks.index import Indexer, add_keyword_paths
from .index import sesip_index


class SESIPMixin:  # pragma: no cover
    def __init__(self):
        self.collection = "sesip"
        self.diff_collection = "sesip_diff"
        self.log_collection = "sesip_log"
        self.skip_update = runtime_config["SESIP_SKIP_UPDATE"]
        self.dset_class = SESIPDataset
        self.dataset_path = current_app.config["DATASET_PATH_SESIP_DIR"]
        self.cert_schema = "sesip"
        # Mapping from page document directories to dataset
        self.dset_folders = {"cert": "cert", "target": "st"}


class SESIPIndexer(Indexer, SESIPMixin):  # pragma: no cover
    doc_types = ["cert", "target"]

    def __init__(self):
        super().__init__()
        self.index = sesip_index()

    def create_document(self, dgst, cert, content):
        index_data = cert["index_data"]
        pdf_data = cert["pdf_data"]
        heuristics = cert["heuristics"]
        frontpage = pdf_data.get("cert_frontpage") or {}

        doc = Document()
        doc.add_text("dgst", dgst)
        doc.add_text("level", index_data["assurance_level"] or "")
        doc.add_text("status", heuristics["status"] or "")

        issued = (index_data.get("issue_date") or {}).get("_value")
        if issued:
            doc.add_date("issue_date", datetime.strptime(issued, "%Y-%m-%d"))
        if frontpage.get("expiry_date"):
            doc.add_date("expiry_date", datetime.strptime(frontpage["expiry_date"], "%Y-%m-%d"))

        add_keyword_paths(doc, "keywords_target", pdf_data.get("st_keywords"))

        doc.add_text("name", index_data["product"] or "")
        doc.add_text("vendor", index_data["developer"] or "")
        doc.add_text("lab", (heuristics.get("cert_lab") or [""])[0])
        doc.add_text("cert_id", index_data["cert_id"])
        doc.add_text("cert_id_tokenized", index_data["cert_id"])
        doc.add_text("body_cert", content["cert"])
        doc.add_text("body_target", content["target"])

        return doc

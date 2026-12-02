import logging
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from dramatiq import pipeline
from flask import current_app
from sec_certs.cert_rules import sesip_rules
from sec_certs.dataset.sesip import SESIPDataset
from tantivy import Document

from .. import mongo, runtime_config
from ..common.diffs import DiffRenderer
from ..common.tasks.archive import Archiver
from ..common.tasks.index import Indexer, add_keyword_paths
from ..common.tasks.notify import Notifier
from ..common.tasks.update import Updater
from ..common.tasks.utils import actor
from .index import sesip_index

logger = logging.getLogger(__name__)

SFR_GROUPS = {sfr: group for group, sfrs in sesip_rules["sesip_sfr"].items() for sfr in sfrs}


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


class SESIPRenderer(DiffRenderer, SESIPMixin):  # pragma: no cover
    def __init__(self):
        super().__init__()
        self.templates = {
            "new": "sesip/notifications/diff_new.html.jinja2",
            "change": "sesip/notifications/diff_change.html.jinja2",
            "remove": "sesip/notifications/diff_remove.html.jinja2",
            "back": "sesip/notifications/diff_back.html.jinja2",
        }
        self.k2map = {
            "index_data": ("TrustCB listing data", False),
            "pdf_data": ("PDF extraction data", False),
            "state": ("state of the certificate object", False),
            "heuristics": ("computed heuristics", True),
        }


class SESIPNotifier(Notifier, SESIPRenderer):
    pass


@actor("sesip_notify", "sesip_notify", "updates", timedelta(hours=1))
def notify(run_id):  # pragma: no cover
    notifier = SESIPNotifier()
    notifier.notify(run_id)


def claimed_sfr_tree(claimed: list[str]) -> dict:
    """Claimed SFRs shaped like the keyword tree."""
    tree: dict = {}
    for sfr in claimed:
        if group := SFR_GROUPS.get(sfr):
            tree.setdefault(group, {})[sfr] = {sfr: 1}
    return {"sesip_sfr": tree} if tree else {}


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
        for scope, level in (heuristics.get("psa_profile_levels") or {}).items():
            doc.add_text("psa", f"{scope}:{level}")
        for profile in (heuristics.get("sesip_profiles") or {}).get("_value", []):
            doc.add_text("profile", profile["family"])
        doc.add_text("standard", frontpage.get("standard") or index_data["standard"] or "")
        doc.add_text("scheme_version", frontpage.get("scheme_version") or "")

        issued = (index_data.get("issue_date") or {}).get("_value")
        if issued:
            doc.add_date("issue_date", datetime.strptime(issued, "%Y-%m-%d"))
        if frontpage.get("expiry_date"):
            doc.add_date("expiry_date", datetime.strptime(frontpage["expiry_date"], "%Y-%m-%d"))

        add_keyword_paths(doc, "keywords_target", pdf_data.get("st_keywords"))
        claimed = (pdf_data.get("st_claimed_sfrs") or {}).get("_value", [])
        add_keyword_paths(doc, "sfr_claimed", claimed_sfr_tree(claimed))

        doc.add_text("name", index_data["product"] or "")
        doc.add_text("vendor", index_data["developer"] or "")
        doc.add_text("lab", (heuristics.get("cert_lab") or [""])[0])
        doc.add_text("cert_id", index_data["cert_id"])
        doc.add_text("cert_id_tokenized", index_data["cert_id"])
        doc.add_text("body_cert", content["cert"])
        doc.add_text("body_target", content["target"])

        return doc


@actor("sesip_reindex_collection", "sesip_reindex_collection", "updates", timedelta(hours=4))
def reindex_collection(to_reindex):  # pragma: no cover
    indexer = SESIPIndexer()
    indexer.reindex(to_reindex)


@actor("sesip_reindex_all", "sesip_reindex_all", "updates", timedelta(hours=1))
def reindex_all():  # pragma: no cover
    ids = [doc["_id"] for doc in mongo.db.sesip.find({}, {"_id": 1})]
    to_reindex = list(ids)
    tasks = []
    for i in range(0, len(to_reindex), 1000):
        j = i + 1000
        tasks.append(reindex_collection.message_with_options(args=(to_reindex[i:j],), pipe_ignore=True))
    pipeline(tasks).run()


class SESIPArchiver(Archiver, SESIPMixin):  # pragma: no cover
    """
    SESIP Dataset
    =============

    ├── auxiliary_datasets
    │   └── sesip_profiles.json
    ├── certs
    │   ├── cert
    │   │   ├── pdf
    │   │   ├── txt
    │   │   └── json
    │   └── st
    │       ├── pdf
    │       ├── txt
    │       └── json
    └── dataset.json
    """

    def archive(self, ids, path, paths):
        with TemporaryDirectory() as tmpdir:
            logger.info(f"Archiving {path}")
            tmpdir = Path(tmpdir)

            profiles = Path(paths["dset_path"]) / "auxiliary_datasets" / "sesip_profiles.json"
            if profiles.exists():
                auxdir = tmpdir / "auxiliary_datasets"
                auxdir.mkdir()
                (auxdir / "sesip_profiles.json").symlink_to(profiles)

            (tmpdir / "dataset.json").symlink_to(paths["output_path"])

            certs = tmpdir / "certs"
            certs.mkdir()
            self.map_artifact_dir(ids, paths["cert"], certs / "cert")
            self.map_artifact_dir(ids, paths["target"], certs / "st")

            logger.info("Running tar...")
            subprocess.run(["tar", "-hczvf", path, "."], cwd=tmpdir)
            logger.info(f"Finished archiving {path}")


@actor("sesip_archive", "sesip_archive", "archive", timedelta(hours=4))
def archive(ids, paths):  # pragma: no cover
    archiver = SESIPArchiver()
    archiver.archive(ids, Path(current_app.instance_path) / current_app.config["DATASET_PATH_SESIP_ARCHIVE"], paths)


@actor("sesip_archive_all", "sesip_archive_all", "archive", timedelta(hours=1))
def archive_all():  # pragma: no cover
    ids = [doc["_id"] for doc in mongo.db.sesip.find({}, {"_id": 1})]
    updater = SESIPUpdater()
    paths = updater.make_dataset_paths()
    archive.send(ids, {name: str(path) for name, path in paths.items()})


class SESIPUpdater(Updater, SESIPMixin):  # pragma: no cover
    def dataset_state(self, dset):
        return dset.state.to_dict()

    def notify(self, run_id):
        notify.send(str(run_id))

    def reindex(self, to_reindex):
        reindex_collection.send(list(to_reindex))

    def archive(self, ids, paths):
        archive.send(ids, paths)


@actor("sesip_update", "sesip_update", "updates", timedelta(hours=16))
def update_data():  # pragma: no cover
    updater = SESIPUpdater()
    updater.update()

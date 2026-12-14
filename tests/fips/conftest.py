import shutil
from collections.abc import Generator
from importlib.resources import as_file, files
from pathlib import Path
from typing import Any

import pytest
import requests
import tests.data.fips.dataset
import tests.data.fips.modules

from sec_certs import constants
from sec_certs.dataset import CPEDataset, CVEDataset, FIPSDataset
from sec_certs.dataset.auxiliary_dataset_handling import CPEDatasetHandler, CPEMatchDictHandler, CVEDatasetHandler
from sec_certs.heuristics.common import compute_cpe_heuristics, compute_related_cves, compute_transitive_vulnerabilities
from sec_certs.heuristics.fips import compute_references
from sec_certs.utils import helpers


@pytest.fixture(scope="module")
def offline_module_pages() -> Generator[None, None, None]:
    """Give FIPS module pages from test data, so if NIST isn't reachable it doesn't matter"""
    real_download = helpers.download_file
    module_url = constants.FIPS_MODULE_URL.format("")

    def download_file(url: str, output: Path, *args: Any, **kwargs: Any) -> int | None:
        if not url.startswith(module_url):
            return real_download(url, output, *args, **kwargs)
        with as_file(files(tests.data.fips.modules) / f"{url.removeprefix(module_url)}.html") as page:
            shutil.copyfile(page, output)
        return requests.codes.ok

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(helpers, "download_file", download_file)
        yield


@pytest.fixture(scope="module")
def toy_dataset() -> FIPSDataset:
    with as_file(files(tests.data.fips.dataset) / "toy_dataset.json") as dataset_path:
        return FIPSDataset.from_json(dataset_path)


@pytest.fixture(scope="module")
def processed_dataset(
    toy_dataset: FIPSDataset, cpe_dataset: CPEDataset, cve_dataset: CVEDataset, tmp_path_factory, offline_module_pages
) -> FIPSDataset:
    tmp_dir = tmp_path_factory.mktemp("fips_dset")
    toy_dataset.copy_dataset(tmp_dir)

    tested_certs = [
        toy_dataset["3095"],
        toy_dataset["3093"],
        toy_dataset["3197"],
        toy_dataset["2441"],
    ]
    toy_dataset.certs = {x.dgst: x for x in tested_certs}

    cpe_handler = CPEDatasetHandler(toy_dataset.auxiliary_datasets_dir)
    cpe_handler.dset = cpe_dataset
    cve_handler = CVEDatasetHandler(toy_dataset.auxiliary_datasets_dir)
    cve_handler.dset = cve_dataset
    cpe_match_dict_handler = CPEMatchDictHandler(toy_dataset.auxiliary_datasets_dir)
    cpe_match_dict_handler.dset = {}
    toy_dataset.aux_handlers = {
        CPEDatasetHandler: cpe_handler,
        CVEDatasetHandler: cve_handler,
        CPEMatchDictHandler: cpe_match_dict_handler,
    }

    toy_dataset.download_all_artifacts()
    toy_dataset.convert_all_pdfs()
    toy_dataset.extract_data()

    for cert in toy_dataset.certs.values():
        cert.heuristics.algorithms = cert.pdf_data.module_algorithms | cert.pdf_data.policy_algorithms

    compute_cpe_heuristics(toy_dataset.aux_handlers[CPEDatasetHandler].dset, toy_dataset.certs.values())
    compute_related_cves(
        toy_dataset.aux_handlers[CPEDatasetHandler].dset,
        toy_dataset.aux_handlers[CVEDatasetHandler].dset,
        toy_dataset.aux_handlers[CPEMatchDictHandler].dset,
        toy_dataset.certs.values(),
    )
    compute_references(toy_dataset.certs, keep_unknowns=True)
    compute_transitive_vulnerabilities(toy_dataset.certs)

    return toy_dataset

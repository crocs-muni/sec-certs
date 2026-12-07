from tantivy import Occur, Query

from ..common.search.fields import DateField, IntField, OptionField, TextField
from ..common.search.query import (
    Errors,
    Facet,
    Search,
    SearchConfig,
    build_must_query,
    get_body_query,
    get_date_query,
    get_id_query,
    get_term_query,
    get_term_set_query,
    get_text_field_query,
    select_by_bitmask,
)
from .index import sesip_index, sesip_schema

sesip_levels = [f"SESIP{i}" for i in range(1, 6)]


class SESIPSearch(Search):
    search_args = {
        "cert_id": TextField(),
        "name": TextField(),
        "body": TextField(),
        "status": OptionField({"active", "archived", "withdrawn", "terminated"}),
        "sort_by": OptionField({"name", "issue_date", "expiry_date", "cert_id", "status", "level"}),
        "sort_dir": OptionField({"desc", "asc"}),
        "level": IntField(base=16),
        "issue_date_from": DateField(),
        "issue_date_to": DateField(),
        "expiry_date_from": DateField(),
        "expiry_date_to": DateField(),
    }
    snippet_fields = {"cert": "body_cert", "target": "body_target"}
    schema = sesip_schema
    index = sesip_index

    config = SearchConfig(
        default_sort_by="issue_date",
        query_targets={"fulltext": "body", "name": "name"},
        facets=(Facet("selected_levels", select_by_bitmask, "level", sesip_levels),),
    )

    @classmethod
    def _build_query(cls, args: dict, broader: bool = False, fulltext: bool = False) -> tuple[Query, Errors]:
        errors = Errors()

        text = [
            (
                Occur.Must,
                get_text_field_query(
                    sesip_index,
                    sesip_schema,
                    args["name"],
                    "name",
                    broader,
                    errors,
                    error_key=None if fulltext else "query",
                ),
            ),
            (
                Occur.Must,
                get_id_query(
                    sesip_index, sesip_schema, args["cert_id"], broader, errors, "cert_id", "cert_id_tokenized"
                ),
            ),
        ]
        if fulltext:
            text.append((Occur.Must, get_body_query(sesip_index, args["body"], ["cert", "target"], errors)))

        query = build_must_query(
            Query.boolean_query(text),
            get_term_query(sesip_schema, "status", args["status"]),
            get_term_set_query(sesip_schema, "level", args["selected_levels"], sesip_levels),
            get_date_query(args["issue_date_from"], args["issue_date_to"], "issue_date", sesip_schema),
            get_date_query(args["expiry_date_from"], args["expiry_date_to"], "expiry_date", sesip_schema),
        )
        return query, errors

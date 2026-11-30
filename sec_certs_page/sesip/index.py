from functools import cache

from tantivy import Index, SchemaBuilder

from ..common.search.index import get_index

sesip_schema = (
    SchemaBuilder()
    # internal purpouse fields
    .add_text_field("dgst", stored=True, tokenizer_name="raw", index_option="basic")
    # option fields
    .add_text_field("level", stored=True, fast=True, tokenizer_name="raw", index_option="basic")
    .add_text_field("status", stored=True, fast=True, tokenizer_name="raw", index_option="basic")
    .add_text_field("psa", stored=True, tokenizer_name="raw", index_option="basic")
    .add_text_field("profile", stored=True, tokenizer_name="raw", index_option="basic")
    .add_text_field("standard", stored=True, tokenizer_name="raw", index_option="basic")
    .add_text_field("scheme_version", stored=True, tokenizer_name="raw", index_option="basic")
    # date fields
    .add_date_field("issue_date", stored=True, indexed=True, fast=True)
    .add_date_field("expiry_date", stored=True, indexed=True, fast=True)
    # keywords and claimed SFRs
    .add_text_field("keywords_target", stored=False, tokenizer_name="raw", index_option="basic")
    .add_text_field("sfr_claimed", stored=False, tokenizer_name="raw", index_option="basic")
    # full-text fields
    .add_text_field("name", stored=True, fast=True)
    .add_text_field("vendor", stored=True, fast=True)
    .add_text_field("lab", stored=True, fast=True)
    .add_text_field("cert_id", stored=True, fast=True, tokenizer_name="raw")
    .add_text_field("cert_id_tokenized", stored=False)
    .add_text_field("body_cert", stored=True)
    .add_text_field("body_target", stored=True)
    .build()
)


@cache
def sesip_index() -> Index:
    return get_index(sesip_schema, "sesip")

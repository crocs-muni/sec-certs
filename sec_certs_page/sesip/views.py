"""SESIP views"""

from flask import redirect, render_template, request, url_for

from ..common.views import register_breadcrumb
from . import sesip
from .search import SESIPSearch


@sesip.route("/")
@register_breadcrumb(sesip, ".", "SESIP")
def index():
    """SESIP index"""
    return render_template("sesip/index.html.jinja2")


@sesip.route("/search/")
@register_breadcrumb(sesip, ".search", "Search")
def search():
    return redirect(url_for(".merged_search", **request.args))


@sesip.route("/mergedsearch/")
@register_breadcrumb(sesip, ".merged_search", "Search")
def merged_search():
    res = SESIPSearch.process_search(request)
    return render_template("sesip/search/search.html.jinja2", **res, title="SESIP search | sec-certs.org")


@sesip.route("/ftsearch/")
@register_breadcrumb(sesip, ".fulltext_search", "Fulltext search")
def fulltext_search():
    args = {**request.args, "search_type": "fulltext"}
    return redirect(url_for(".merged_search", **args))

"""SESIP commands."""

import json

import click

from .. import mongo
from ..common.mongo import collection_status
from . import sesip
from .mongo import create as create_collection
from .mongo import drop as drop_collection
from .mongo import query as query_collection


@sesip.cli.command("create", help="Create the DB of SESIP certs.")
def create():  # pragma: no cover
    create_collection()


@sesip.cli.command("drop", help="Drop the DB of SESIP certs.")
def drop():  # pragma: no cover
    drop_collection()


@sesip.cli.command("query", help="Query the MongoDB for certs.")
@click.option("-p", "--projection", type=json.loads, help="Projection to use with the query.")
@click.argument("query", type=json.loads)
def query(query, projection):  # pragma: no cover
    docs = query_collection(query, projection)
    for doc in docs:
        print(json.dumps(doc, indent=2))


@sesip.cli.command("status", help="Print status information for the MongoDB collection.")
def status():  # pragma: no cover
    collection_status(mongo.db.sesip)

from .. import mongo
from ..common.mongo import create_collection, drop_collection, query_collection


def create():
    create_collection("sesip", ["index_data.product"], ["index_data.cert_id"])


def drop():
    drop_collection(mongo.db.sesip)


def query(query, projection):
    return query_collection(query, projection, mongo.db.sesip)

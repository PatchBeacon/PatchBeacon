"""Indexed product identifiers; supports CSAF 2.0 purl and 2.1 purls."""
from sqlalchemy import Table, Column, BigInteger, Text, ForeignKeyConstraint, Index, select
from sqlalchemy.dialects.postgresql import insert
from .database import Base
from .normalization_v1 import products

identifiers = Table("revision_product_identifiers", Base.metadata,
    Column("revision_id", BigInteger, primary_key=True),
    Column("product_id", Text, primary_key=True),
    Column("kind", Text, primary_key=True),
    Column("value", Text, primary_key=True),
    ForeignKeyConstraint(["revision_id", "product_id"],
                         ["revision_products.revision_id", "revision_products.product_id"]))
Index("ix_revision_product_identifiers_lookup", identifiers.c.kind, identifiers.c.value)

def extract_identifiers(revision_id, product_id, helper):
    for kind, values in (("purl", [helper.get("purl"), *helper.get("purls", [])]),
                         ("cpe", [helper.get("cpe")])):
        for value in dict.fromkeys(v for v in values if v):
            yield dict(revision_id=revision_id, product_id=product_id, kind=kind, value=value)

def project_identifiers(connection, revision_id):
    rows = connection.execute(select(products.c.product_id, products.c.identification)
                              .where(products.c.revision_id == revision_id)).all()
    values = [value for pid, helper in rows
              for value in extract_identifiers(revision_id, pid, helper)]
    for offset in range(0, len(values), 1000):
        connection.execute(insert(identifiers).on_conflict_do_nothing(), values[offset:offset+1000])

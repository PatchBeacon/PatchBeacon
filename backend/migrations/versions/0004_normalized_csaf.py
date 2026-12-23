"""Create revision-scoped projections and backfill stored CSAF documents."""
from alembic import op, context
import sqlalchemy as sa
from patchbeacon.normalization_v1 import TABLES, project

revision = "0004_normalized_csaf"
down_revision = "0003_integrity_evidence"
branch_labels = None
depends_on = None

def upgrade():
    if context.is_offline_mode():
        raise RuntimeError("Revision 0004 requires an online database for backfill")
    bind = op.get_bind()
    # Serialize with the running collector before touching the stored revisions.
    bind.execute(sa.text("SELECT pg_advisory_xact_lock(:id)"), {"id": 0x5041544348424541})
    for table in TABLES:
        table.create(bind)
    last_id = 0
    while True:
        batch = bind.execute(sa.text("""
            SELECT id, raw_document FROM advisory_revisions
            WHERE id > :last_id ORDER BY id LIMIT 100
        """), {"last_id": last_id}).mappings().all()
        if not batch:
            break
        for row in batch:
            project(bind, row["id"], row["raw_document"])
            last_id = row["id"]
    op.execute("""
        CREATE VIEW latest_advisory_revisions AS
        SELECT DISTINCT ON (advisory_id) advisory_id, id AS revision_id,
               version, release_date, imported_at
        FROM advisory_revisions
        ORDER BY advisory_id, release_date DESC, imported_at DESC, id DESC
    """)
    op.execute("""
        CREATE VIEW revision_remediation_products AS
        SELECT t.revision_id, t.vulnerability_ordinal, t.remediation_ordinal,
               t.target_id AS product_id
        FROM revision_remediation_targets t
        JOIN revision_products p ON p.revision_id=t.revision_id AND p.product_id=t.target_id
        WHERE t.target_type='product'
        UNION
        SELECT t.revision_id, t.vulnerability_ordinal, t.remediation_ordinal, g.product_id
        FROM revision_remediation_targets t
        JOIN revision_product_groups g ON g.revision_id=t.revision_id AND g.group_id=t.target_id
        JOIN revision_products p ON p.revision_id=g.revision_id AND p.product_id=g.product_id
        WHERE t.target_type='group'
    """)

def downgrade():
    op.execute("DROP VIEW revision_remediation_products")
    op.execute("DROP VIEW latest_advisory_revisions")
    for table in reversed(TABLES):
        table.drop(op.get_bind())

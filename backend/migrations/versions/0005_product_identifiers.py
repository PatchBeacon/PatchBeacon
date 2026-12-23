"""Index CSAF 2.0 and 2.1 product identifiers."""
from alembic import op, context
import sqlalchemy as sa
from patchbeacon.product_identifiers import identifiers, project_identifiers

revision = "0005_product_identifiers"
down_revision = "0004_normalized_csaf"
branch_labels = None
depends_on = None

def upgrade():
    if context.is_offline_mode():
        raise RuntimeError("Revision 0005 requires an online database")
    bind = op.get_bind()
    bind.execute(sa.text("SELECT pg_advisory_xact_lock(:id)"), {"id": 0x5041544348424541})
    identifiers.create(bind, checkfirst=True)
    last_id = 0
    while True:
        ids = bind.execute(sa.text("""
            SELECT id FROM advisory_revisions WHERE id > :last_id ORDER BY id LIMIT 100
        """), {"last_id": last_id}).scalars().all()
        if not ids:
            break
        for rid in ids:
            project_identifiers(bind, rid)
        last_id = ids[-1]

def downgrade():
    identifiers.drop(op.get_bind())

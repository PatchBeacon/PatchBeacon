"""Permit metadata-only Linux feed snapshots; preserve all existing evidence."""
from alembic import op
from sqlalchemy.dialects.postgresql import BYTEA

revision="0019_storage_policy"
down_revision="0018_vex_wip"
branch_labels=None
depends_on=None

def upgrade():
    op.alter_column("linux_feed_snapshots","compressed_payload",existing_type=BYTEA(),nullable=True)

def downgrade():
    # An empty payload explicitly represents omitted evidence; no original
    # bytes can be reconstructed when retention was disabled.
    op.execute("UPDATE linux_feed_snapshots SET compressed_payload=decode('','hex') WHERE compressed_payload IS NULL")
    op.alter_column("linux_feed_snapshots","compressed_payload",existing_type=BYTEA(),nullable=False)

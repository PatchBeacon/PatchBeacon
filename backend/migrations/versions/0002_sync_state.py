"""Persist import progress and HTTP cache validators."""
from alembic import op
import sqlalchemy as sa

revision = "0002_sync_state"
down_revision = "0001_csaf_storage"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table("document_sync_state",
        sa.Column("provider_url", sa.Text(), primary_key=True),
        sa.Column("source_url", sa.Text(), primary_key=True),
        sa.Column("updated_marker", sa.Text()),
        sa.Column("etag", sa.Text()),
        sa.Column("last_modified", sa.Text()),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("sync_runs",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("imported", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("unchanged", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("errors", sa.BigInteger(), server_default="0", nullable=False))

def downgrade():
    op.drop_table("sync_runs")
    op.drop_table("document_sync_state")

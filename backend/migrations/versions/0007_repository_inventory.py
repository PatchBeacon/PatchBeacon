"""Persist repository and candidate observations with host snapshots."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0007_repository_inventory"
down_revision = "0006_linux_inventory"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table("linux_repository_scans",
        sa.Column("snapshot_id", sa.BigInteger(), sa.ForeignKey("linux_inventory_snapshots.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("mode", sa.Text(), nullable=False),
        sa.Column("issues", postgresql.JSONB(), nullable=False))
    op.create_table("linux_repositories",
        sa.Column("snapshot_id", sa.BigInteger(), sa.ForeignKey("linux_repository_scans.snapshot_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("ordinal", sa.Integer(), primary_key=True),
        sa.Column("repository_id", sa.Text(), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False))
    op.create_index("ix_linux_repositories_id", "linux_repositories", ["snapshot_id","repository_id"])
    op.create_table("linux_repository_candidates",
        sa.Column("snapshot_id", sa.BigInteger(), sa.ForeignKey("linux_repository_scans.snapshot_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("ordinal", sa.Integer(), primary_key=True),
        sa.Column("package", sa.Text(), nullable=False),
        sa.Column("architecture", sa.Text(), nullable=False),
        sa.Column("version", sa.Text(), nullable=False),
        sa.Column("repository_id", sa.Text(), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False))
    op.create_index("ix_linux_repo_candidates_package", "linux_repository_candidates", ["snapshot_id","package","architecture"])

def downgrade():
    for table in ("linux_repository_candidates","linux_repositories","linux_repository_scans"):
        op.drop_table(table)

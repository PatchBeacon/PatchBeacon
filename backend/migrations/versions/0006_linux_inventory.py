"""Persist Linux host snapshots and current vendor rules."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0006_linux_inventory"
down_revision = "0005_product_identifiers"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table("linux_inventory_snapshots",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("host_key", sa.Text(), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("distribution", sa.Text(), nullable=False),
        sa.Column("release", sa.Text(), nullable=False),
        sa.Column("family", sa.Text(), nullable=False),
        sa.Column("architecture", sa.Text(), nullable=False),
        sa.Column("running_kernel", sa.Text(), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False))
    op.create_index("ix_linux_inventory_host_time", "linux_inventory_snapshots", ["host_key", "collected_at"])
    op.create_table("linux_inventory_packages",
        sa.Column("snapshot_id", sa.BigInteger(), sa.ForeignKey("linux_inventory_snapshots.id"), primary_key=True),
        sa.Column("ordinal", sa.Integer(), primary_key=True),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("version", sa.Text(), nullable=False),
        sa.Column("architecture", sa.Text(), nullable=False),
        sa.Column("source_name", sa.Text(), nullable=False),
        sa.Column("source_version", sa.Text(), nullable=False),
        sa.Column("vendor", sa.Text(), nullable=False))
    op.create_table("linux_feed_snapshots",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("compressed_payload", postgresql.BYTEA(), nullable=False),
        sa.UniqueConstraint("source", "sha256"))
    op.create_table("linux_feed_state",
        sa.Column("source", sa.Text(), primary_key=True),
        sa.Column("snapshot_id", sa.BigInteger(), sa.ForeignKey("linux_feed_snapshots.id"), nullable=False),
        sa.Column("etag", sa.Text()),
        sa.Column("last_modified", sa.Text()),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("linux_package_rules",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("snapshot_id", sa.BigInteger(), sa.ForeignKey("linux_feed_snapshots.id"), nullable=False),
        sa.Column("distribution", sa.Text(), nullable=False),
        sa.Column("release", sa.Text(), nullable=False),
        sa.Column("package", sa.Text(), nullable=False),
        sa.Column("cve", sa.Text(), nullable=False),
        sa.Column("package_kind", sa.Text(), nullable=False),
        sa.Column("rule", postgresql.JSONB(), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False))
    op.create_index("ix_linux_rules_match", "linux_package_rules", ["distribution", "release", "package_kind", "package"])
    op.create_index("ix_linux_rules_source", "linux_package_rules", ["source"])
    op.create_index("ix_linux_rules_cve", "linux_package_rules", ["cve"])

def downgrade():
    for table in ("linux_package_rules", "linux_feed_state", "linux_feed_snapshots",
                  "linux_inventory_packages", "linux_inventory_snapshots"):
        op.drop_table(table)

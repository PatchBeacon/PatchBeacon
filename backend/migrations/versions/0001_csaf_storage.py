"""Initial CSAF storage schema."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0001_csaf_storage"
down_revision = None
branch_labels = None
depends_on = None

def upgrade():
    op.create_table("providers",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("metadata_url", sa.Text(), nullable=False, unique=True),
        sa.Column("name", sa.Text(), nullable=False))
    op.create_table("advisories",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("provider_id", sa.BigInteger(), sa.ForeignKey("providers.id"), nullable=False),
        sa.Column("tracking_id", sa.Text(), nullable=False),
        sa.UniqueConstraint("provider_id", "tracking_id"))
    op.create_index("ix_advisories_provider_id", "advisories", ["provider_id"])
    op.create_table("advisory_revisions",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("advisory_id", sa.BigInteger(), sa.ForeignKey("advisories.id"), nullable=False),
        sa.Column("version", sa.Text(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("source_url", sa.Text(), nullable=False),
        sa.Column("release_date", sa.DateTime(timezone=True), nullable=False),
        sa.Column("imported_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("raw_document", postgresql.JSONB(), nullable=False),
        sa.Column("original_bytes", postgresql.BYTEA(), nullable=False),
        sa.UniqueConstraint("advisory_id", "sha256"))
    op.create_index("ix_advisory_revisions_advisory_id", "advisory_revisions", ["advisory_id"])
    op.create_table("revision_vulnerabilities",
        sa.Column("revision_id", sa.BigInteger(), sa.ForeignKey("advisory_revisions.id"), primary_key=True),
        sa.Column("ordinal", sa.Integer(), primary_key=True),
        sa.Column("cve_id", sa.Text(), nullable=True),
        sa.Column("details", postgresql.JSONB(), nullable=False))
    op.create_index("ix_revision_vulnerabilities_cve_id", "revision_vulnerabilities", ["cve_id"])

def downgrade():
    for table in ("revision_vulnerabilities", "advisory_revisions", "advisories", "providers"):
        op.drop_table(table)

"""Record cryptographic evidence for downloaded revisions."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0003_integrity_evidence"
down_revision = "0002_sync_state"
branch_labels = None
depends_on = None

def upgrade():
    for name in ("checksum_algorithm", "signing_fingerprint", "primary_fingerprint"):
        op.add_column("advisory_revisions", sa.Column(name, sa.Text(), nullable=True))
    for name in ("checksum_bytes", "signature_bytes"):
        op.add_column("advisory_revisions", sa.Column(name, postgresql.BYTEA(), nullable=True))

def downgrade():
    for name in ("signature_bytes", "checksum_bytes", "primary_fingerprint",
                 "signing_fingerprint", "checksum_algorithm"):
        op.drop_column("advisory_revisions", name)

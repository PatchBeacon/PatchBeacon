"""Retain package manager origin hints separately from candidate versions."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0008_repository_origins"
down_revision = "0007_repository_inventory"
branch_labels = None
depends_on = None

def upgrade():
    op.add_column("linux_repository_scans", sa.Column("installed_origins",
        postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))

def downgrade():
    op.drop_column("linux_repository_scans", "installed_origins")

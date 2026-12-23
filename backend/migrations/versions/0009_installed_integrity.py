"""Store optional native package metadata audits separately from trust evidence."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0009_installed_integrity"
down_revision = "0008_repository_origins"
branch_labels = None
depends_on = None

def upgrade():
    op.add_column("linux_repository_scans", sa.Column("installed_integrity", postgresql.JSONB(), nullable=True))

def downgrade():
    op.drop_column("linux_repository_scans","installed_integrity")

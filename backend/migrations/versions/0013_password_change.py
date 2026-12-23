"""Require initial password replacement for installer-provisioned accounts."""
from alembic import op
import sqlalchemy as sa

revision = "0013_password_change"
down_revision = "0012_api_users"
branch_labels = None
depends_on = None

def upgrade():
    op.add_column("api_users", sa.Column("must_change_password", sa.Boolean(),
                  nullable=False, server_default=sa.false()))

def downgrade():
    op.drop_column("api_users", "must_change_password")

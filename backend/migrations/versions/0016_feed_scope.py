"""Track which host release scopes were projected from a vendor archive."""
from alembic import op
from sqlalchemy import Column
from sqlalchemy.dialects.postgresql import JSONB

revision="0016_feed_scope"
down_revision="0015_cve_catalog"
branch_labels=None
depends_on=None

def upgrade():
    # NULL denotes an unknown/legacy projection, not an empty scope.
    op.add_column("linux_feed_state",Column("scope_filter",JSONB(none_as_null=True),nullable=True))

def downgrade():
    op.drop_column("linux_feed_state","scope_filter")

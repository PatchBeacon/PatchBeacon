"""Retained rules keep their original content snapshot; state tracks freshness."""
from alembic import op

revision="0020_incremental_linux_rules"
down_revision="0019_storage_policy"
branch_labels=None
depends_on=None

def upgrade():
    # Current rule membership is now determined transactionally by source,
    # independently of the snapshot in which each rule last changed.
    pass

def downgrade():
    # Restore the previous read-side invariant for older releases.
    op.execute("""
        UPDATE linux_package_rules r SET snapshot_id=s.snapshot_id
        FROM linux_feed_state s WHERE r.source=s.source AND r.snapshot_id<>s.snapshot_id
    """)

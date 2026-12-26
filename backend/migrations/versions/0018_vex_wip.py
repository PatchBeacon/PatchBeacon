"""Invalidate the old VEX projection after correcting publisher WIP mapping."""
from alembic import op

revision="0018_vex_wip"
down_revision="0017_repository_decisions"
branch_labels=None
depends_on=None

def invalidate():
    # Keep raw snapshots and historical assessments; reproject on refresh.
    op.execute("""
        UPDATE linux_feed_state
        SET scope_filter=NULL, checked_at=LEAST(checked_at,now()-interval '2 days')
        WHERE source='vex-ubuntu'
    """)

def upgrade():
    invalidate()

def downgrade():
    invalidate()

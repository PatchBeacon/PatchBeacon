"""Persist administrator repository decisions separately from signature evidence."""
from alembic import op
import sqlalchemy as sa

revision="0017_repository_decisions"
down_revision="0016_feed_scope"
branch_labels=None
depends_on=None

def upgrade():
    op.create_table("repository_decisions",
        sa.Column("host_key",sa.Text(),sa.ForeignKey("managed_hosts.host_key",ondelete="CASCADE"),primary_key=True),
        sa.Column("scope",sa.String(64),primary_key=True),
        sa.Column("decision",sa.Text(),nullable=False),
        sa.Column("actor",sa.Text(),nullable=False),
        sa.Column("changed_at",sa.DateTime(timezone=True),server_default=sa.func.now(),nullable=False),
        sa.CheckConstraint("decision IN ('trusted','untrusted')",name="ck_repository_decision"))

def downgrade():
    op.drop_table("repository_decisions")

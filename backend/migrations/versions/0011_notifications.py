"""Notification event ledger and durable channel delivery state."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0011_notifications"
down_revision = "0010_managed_hosts"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table("notification_events",
        sa.Column("id",sa.BigInteger(),sa.Identity(),primary_key=True),
        sa.Column("event_key",sa.String(64),nullable=False,unique=True),
        sa.Column("assessment_id",sa.BigInteger(),sa.ForeignKey("host_assessments.id",ondelete="CASCADE"),nullable=False),
        sa.Column("host_key",sa.Text(),nullable=False),
        sa.Column("kind",sa.Text(),nullable=False),
        sa.Column("cve",sa.Text(),nullable=False),
        sa.Column("created_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.text("clock_timestamp()")),
        sa.Column("payload",postgresql.JSONB(),nullable=False))
    op.create_index("ix_notification_events_host","notification_events",["host_key","id"])
    op.create_index("ix_notification_events_kind","notification_events",["kind","created_at","id"])
    op.create_table("notification_channels",
        sa.Column("channel_id",sa.Text(),primary_key=True),
        sa.Column("created_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.text("clock_timestamp()")),
        sa.Column("include_existing",sa.Boolean(),nullable=False))
    op.create_table("notification_deliveries",
        sa.Column("id",sa.BigInteger(),sa.Identity(),primary_key=True),
        sa.Column("channel_id",sa.Text(),sa.ForeignKey("notification_channels.channel_id"),nullable=False),
        sa.Column("event_id",sa.BigInteger(),sa.ForeignKey("notification_events.id",ondelete="CASCADE"),nullable=False),
        sa.Column("status",sa.Text(),nullable=False,server_default="PENDING"),
        sa.Column("attempts",sa.Integer(),nullable=False,server_default="0"),
        sa.Column("next_attempt_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
        sa.Column("last_attempt_at",sa.DateTime(timezone=True)),
        sa.Column("delivered_at",sa.DateTime(timezone=True)),
        sa.Column("error_code",sa.Text()),
        sa.UniqueConstraint("channel_id","event_id"),
        sa.CheckConstraint("status IN ('PENDING','DELIVERED','FAILED')"),
        sa.CheckConstraint("attempts >= 0"))
    op.create_index("ix_notification_due","notification_deliveries",["channel_id","status","next_attempt_at","id"])

def downgrade():
    for table in ("notification_deliveries","notification_channels","notification_events"):
        op.drop_table(table)

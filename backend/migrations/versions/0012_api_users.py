"""Host deadlines, durable scan requests and local API identities."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0012_api_users"
down_revision = "0011_notifications"
branch_labels = None
depends_on = None

def upgrade():
    op.add_column("managed_hosts",sa.Column("scan_timeout_seconds",sa.Integer()))
    op.create_check_constraint("ck_managed_host_timeout","managed_hosts",
        "scan_timeout_seconds IS NULL OR scan_timeout_seconds BETWEEN 30 AND 3600")
    op.add_column("managed_hosts",sa.Column("scan_requested",sa.Boolean(),nullable=False,server_default=sa.false()))
    op.create_table("api_users",
        sa.Column("username",sa.Text(),primary_key=True),
        sa.Column("password_hash",sa.Text(),nullable=False),
        sa.Column("role",sa.Text(),nullable=False),
        sa.Column("enabled",sa.Boolean(),nullable=False,server_default=sa.true()),
        sa.Column("created_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
        sa.CheckConstraint("role IN ('admin','operator','viewer')"))
    op.create_table("api_sessions",
        sa.Column("token_hash",sa.String(64),primary_key=True),
        sa.Column("username",sa.Text(),sa.ForeignKey("api_users.username",ondelete="CASCADE"),nullable=False),
        sa.Column("expires_at",sa.DateTime(timezone=True),nullable=False))
    op.create_index("ix_api_sessions_user","api_sessions",["username"])
    op.create_index("ix_api_sessions_expiry","api_sessions",["expires_at"])
    op.create_table("api_login_limits",
        sa.Column("bucket",sa.Text(),primary_key=True),
        sa.Column("window_started",sa.DateTime(timezone=True),nullable=False),
        sa.Column("attempts",sa.Integer(),nullable=False))
    op.create_table("api_audit",
        sa.Column("id",sa.BigInteger(),sa.Identity(),primary_key=True),
        sa.Column("actor",sa.Text(),nullable=False),
        sa.Column("action",sa.Text(),nullable=False),
        sa.Column("target",sa.Text(),nullable=False),
        sa.Column("created_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()))
    op.create_index("ix_api_audit_actor","api_audit",["actor","id"])

def downgrade():
    for table in ("api_audit","api_login_limits","api_sessions","api_users"):
        op.drop_table(table)
    op.drop_column("managed_hosts","scan_requested")
    op.drop_constraint("ck_managed_host_timeout","managed_hosts",type_="check")
    op.drop_column("managed_hosts","scan_timeout_seconds")

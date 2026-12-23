"""Managed host configuration and append-only assessment observations."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0010_managed_hosts"
down_revision = "0009_installed_integrity"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table("managed_hosts",
        sa.Column("host_key",sa.Text(),primary_key=True),
        sa.Column("hostname",sa.Text(),nullable=False),
        sa.Column("username",sa.Text(),nullable=False),
        sa.Column("port",sa.Integer(),nullable=False),
        sa.Column("identity_file",sa.Text(),nullable=False),
        sa.Column("known_hosts",sa.Text(),nullable=False),
        sa.Column("interval_minutes",sa.Integer(),nullable=False),
        sa.Column("enabled",sa.Boolean(),nullable=False,server_default=sa.true()),
        sa.Column("cache_only",sa.Boolean(),nullable=False,server_default=sa.false()),
        sa.Column("live_policy",sa.Text()),
        sa.Column("verify_installed",sa.Integer()),
        sa.Column("upstream_release",sa.Text()),
        sa.Column("created_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
        sa.Column("updated_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
        sa.Column("next_scan_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
        sa.CheckConstraint("port BETWEEN 1 AND 65535"),
        sa.CheckConstraint("interval_minutes BETWEEN 5 AND 10080"),
        sa.CheckConstraint("verify_installed IS NULL OR verify_installed BETWEEN 1 AND 1000"))
    op.create_index("ix_managed_hosts_due","managed_hosts",["enabled","next_scan_at"])
    op.create_table("host_scan_runs",
        sa.Column("id",sa.BigInteger(),sa.Identity(),primary_key=True),
        sa.Column("host_key",sa.Text(),sa.ForeignKey("managed_hosts.host_key"),nullable=False),
        sa.Column("started_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
        sa.Column("finished_at",sa.DateTime(timezone=True)),
        sa.Column("trigger",sa.Text(),nullable=False),
        sa.Column("status",sa.Text(),nullable=False),
        sa.Column("stage",sa.Text(),nullable=False),
        sa.Column("error_code",sa.Text()),
        sa.Column("snapshot_id",sa.BigInteger(),sa.ForeignKey("linux_inventory_snapshots.id")),
        sa.Column("settings",postgresql.JSONB(),nullable=False),
        sa.CheckConstraint("status IN ('RUNNING','COMPLETED','PARTIAL','FAILED','ABANDONED')"),
        sa.CheckConstraint("trigger IN ('scheduled','manual')"))
    op.create_index("ix_host_scan_runs_history","host_scan_runs",["host_key","id"])
    op.create_index("uq_host_scan_running","host_scan_runs",["host_key"],unique=True,
                    postgresql_where=sa.text("status = 'RUNNING'"))
    op.create_table("host_assessments",
        sa.Column("id",sa.BigInteger(),sa.Identity(),primary_key=True),
        sa.Column("host_key",sa.Text(),nullable=False),
        sa.Column("snapshot_id",sa.BigInteger(),sa.ForeignKey("linux_inventory_snapshots.id"),nullable=False),
        sa.Column("scan_run_id",sa.BigInteger(),sa.ForeignKey("host_scan_runs.id"),unique=True),
        sa.Column("assessed_at",sa.DateTime(timezone=True),nullable=False),
        sa.Column("summary",postgresql.JSONB(),nullable=False),
        sa.Column("status_counts",postgresql.JSONB(),nullable=False),
        sa.Column("finding_count",sa.Integer(),nullable=False))
    op.create_index("ix_host_assessments_history","host_assessments",["host_key","id"])
    op.create_index("ix_host_assessments_snapshot","host_assessments",["snapshot_id"])
    op.create_table("host_assessment_findings",
        sa.Column("assessment_id",sa.BigInteger(),sa.ForeignKey("host_assessments.id"),primary_key=True),
        sa.Column("ordinal",sa.Integer(),primary_key=True),
        sa.Column("package_ordinal",sa.Integer(),nullable=False),
        sa.Column("package",sa.Text(),nullable=False),
        sa.Column("architecture",sa.Text(),nullable=False),
        sa.Column("cve",sa.Text(),nullable=False),
        sa.Column("status",sa.Text(),nullable=False),
        sa.Column("vendor_source",sa.Text(),nullable=False),
        sa.Column("details",postgresql.JSONB(),nullable=False),
        sa.CheckConstraint("status IN ('VULNERABLE','PATCHED','NOT_AFFECTED','UNKNOWN')"))
    op.create_index("ix_assessment_findings_cve","host_assessment_findings",["cve","assessment_id"])
    op.create_index("ix_assessment_findings_status","host_assessment_findings",["assessment_id","status"])

def downgrade():
    for table in ("host_assessment_findings","host_assessments","host_scan_runs","managed_hosts"):
        op.drop_table(table)

"""Support password-authenticated managed hosts."""
from alembic import op
import sqlalchemy as sa
revision="0014_ssh_passwords"
down_revision="0013_password_change"
branch_labels=None
depends_on=None

def upgrade():
    op.add_column("managed_hosts",sa.Column("auth_method",sa.Text(),nullable=False,server_default="key"))
    op.add_column("managed_hosts",sa.Column("password_ciphertext",sa.Text()))
    op.add_column("managed_hosts",sa.Column("host_fingerprint",sa.Text()))
    op.alter_column("managed_hosts","identity_file",nullable=True)
    op.alter_column("managed_hosts","known_hosts",nullable=True)
    op.create_check_constraint("ck_managed_hosts_ssh_auth","managed_hosts",
        "(auth_method='key' AND identity_file IS NOT NULL AND known_hosts IS NOT NULL AND password_ciphertext IS NULL AND host_fingerprint IS NULL) OR "
        "(auth_method='password' AND identity_file IS NULL AND known_hosts IS NULL AND password_ciphertext IS NOT NULL AND host_fingerprint IS NOT NULL)")

def downgrade():
    op.execute("""DO $$ BEGIN
      IF EXISTS(SELECT 1 FROM managed_hosts WHERE auth_method='password') THEN
        RAISE EXCEPTION 'Convert password hosts to SSH key authentication before downgrade';
      END IF;
    END $$""")
    op.drop_constraint("ck_managed_hosts_ssh_auth","managed_hosts",type_="check")
    op.alter_column("managed_hosts","identity_file",nullable=False)
    op.alter_column("managed_hosts","known_hosts",nullable=False)
    for column in ("host_fingerprint","password_ciphertext","auth_method"):
        op.drop_column("managed_hosts",column)

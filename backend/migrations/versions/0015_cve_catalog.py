"""Safe date normalization for the host-independent CVE catalogue."""
from alembic import op

revision="0015_cve_catalog"
down_revision="0014_ssh_passwords"
branch_labels=None
depends_on=None

def upgrade():
    # Feed dates are untrusted text. Accept only ISO dates or timestamps with
    # an explicit zone. Never use CVE identifier years or import dates.
    op.execute("""
        CREATE FUNCTION patchbeacon_feed_date(value text) RETURNS date
        LANGUAGE plpgsql STABLE STRICT AS $$
        BEGIN
            IF length(value)>64 THEN RETURN NULL; END IF;
            IF value ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' THEN
                IF pg_input_is_valid(value,'date') THEN RETURN value::date; END IF;
            ELSIF value ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$' THEN
                IF pg_input_is_valid(value,'timestamp with time zone') THEN
                    RETURN (value::timestamptz AT TIME ZONE 'UTC')::date;
                END IF;
            END IF;
            RETURN NULL;
        END;
        $$;
    """)

def downgrade():
    op.execute("DROP FUNCTION patchbeacon_feed_date(text)")

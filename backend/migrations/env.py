"""Alembic migration environment."""
from alembic import context
from patchbeacon.config import load_settings
from patchbeacon.database import Base, make_engine
from patchbeacon import normalization_v1, product_identifiers  # Register projection tables.

settings = load_settings()
if context.is_offline_mode():
    context.configure(url=settings.database_url, target_metadata=Base.metadata,
                      literal_binds=True, dialect_opts={"paramstyle": "named"})
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = make_engine(settings.database_url)
    try:
        with engine.connect() as connection:
            context.configure(connection=connection, target_metadata=Base.metadata)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()

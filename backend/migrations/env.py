from alembic import context

from app.database import create_engine
from app.storage_v7 import metadata

engine = create_engine()
with engine.connect() as connection:
    context.configure(connection=connection, target_metadata=metadata)
    with context.begin_transaction():
        context.run_migrations()
engine.dispose()

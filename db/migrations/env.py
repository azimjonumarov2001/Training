import asyncio
import sys
import os
from logging.config import fileConfig

# --- КРИТИЧЕСКИ ВАЖНО: Добавляем корневую директорию проекта в sys.path ---
# Это позволяет Python найти ваши модули config и db.base.main
sys.path.insert(0, os.path.abspath(os.path.join(os.getcwd(), "..", "..")))
# -------------------------------------------------------------------------

from alembic import context
from sqlalchemy import pool
from sqlalchemy.ext.asyncio import async_engine_from_config

# импортируем конфиг приложения
from config import settings

# импортируем Base и модели из db/base/main.py
# Все ваши модели должны быть импортированы здесь или определены в файле main.py
from db.base.main import Base

# Alembic Config object
config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Метаданные для autogenerate
target_metadata = Base.metadata


def run_migrations_offline():
    context.configure(
        url=settings.DATABASE_URL,
        target_metadata=target_metadata,
        literal_binds=True,
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection):
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online():
    connectable = async_engine_from_config(
        {"sqlalchemy.url": settings.DATABASE_URL},
        poolclass=pool.NullPool,
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())

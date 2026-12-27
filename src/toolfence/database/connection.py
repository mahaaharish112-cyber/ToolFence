"""Database engine and SQLAlchemy session management."""

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from toolfence.database.models import Base


class Database:
    """Manage a ToolFence database engine and its sessions."""

    def __init__(self, database_url: str) -> None:
        """Initialize the database without creating tables automatically."""

        if not isinstance(database_url, str) or not database_url.strip():
            raise ValueError("A valid database URL is required.")

        url = make_url(database_url)

        engine_options: dict[str, object] = {
            "pool_pre_ping": True,
        }

        if url.drivername.startswith("sqlite"):
            engine_options["connect_args"] = {
                "check_same_thread": False,
                "timeout": 5,
            }

            if url.database in (None, "", ":memory:"):
                engine_options["poolclass"] = StaticPool

        self.engine: Engine = create_engine(
            url,
            **engine_options,
        )

        if url.drivername.startswith("sqlite"):
            self._configure_sqlite()

        self.session_factory = sessionmaker(
            bind=self.engine,
            class_=Session,
            autoflush=False,
            expire_on_commit=False,
        )

    def _configure_sqlite(self) -> None:
        """Enable SQLite foreign-key enforcement and a bounded busy timeout."""

        @event.listens_for(self.engine, "connect")
        def configure_connection(
            dbapi_connection: DBAPIConnection,
            connection_record: object,
        ) -> None:
            del connection_record

            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA busy_timeout=5000")
            finally:
                cursor.close()

    def initialize(self) -> None:
        """Create missing database tables and their associated triggers."""

        Base.metadata.create_all(self.engine)

    @contextmanager
    def session_scope(self) -> Iterator[Session]:
        """Provide a transaction-scoped session.

        Successful operations commit automatically.
        Failed operations roll back and propagate the original exception.
        Sessions are always closed.
        """

        session = self.session_factory()

        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def dispose(self) -> None:
        """Close database connections and release the connection pool."""

        self.engine.dispose()

"""
Database configuration and session management for SQLAlchemy.
"""
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./vaultshare.db")

# For SQLite, check_same_thread=False allows multi-threaded requests in FastAPI
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def init_db():
    """Ensure database schema is created and missing columns in SQLite are added."""
    Base.metadata.create_all(bind=engine)
    if DATABASE_URL.startswith("sqlite"):
        with engine.connect() as conn:
            from sqlalchemy import text
            try:
                res = conn.execute(text("PRAGMA table_info(files)")).fetchall()
                existing_cols = [c[1] for c in res]
                if "is_starred" not in existing_cols:
                    conn.execute(text("ALTER TABLE files ADD COLUMN is_starred BOOLEAN DEFAULT 0"))
                if "encryption_mode" not in existing_cols:
                    conn.execute(text("ALTER TABLE files ADD COLUMN encryption_mode VARCHAR(32) DEFAULT 'SYSTEM_KEY'"))
                if "custom_salt" not in existing_cols:
                    conn.execute(text("ALTER TABLE files ADD COLUMN custom_salt VARCHAR(64)"))
                if "key_hint" not in existing_cols:
                    conn.execute(text("ALTER TABLE files ADD COLUMN key_hint VARCHAR(128)"))
                conn.commit()
            except Exception:
                pass


def get_db():
    """FastAPI dependency for database session yielding and closing."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

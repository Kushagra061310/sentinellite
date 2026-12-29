"""Database tables for alerts, approvals and the audit log (SQLAlchemy 2.x).

Locally this uses a SQLite file unless DATABASE_URL is set (in the environment or backend/.env).
"""
import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import (JSON, Boolean, DateTime, Float, ForeignKey, String, Text,
                        create_engine, event)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.pool import NullPool

# Local runs: read backend/.env. Real environment variables win.
_env = Path(__file__).parent / ".env"
if _env.exists():
    for _line in _env.read_text(encoding="utf-8-sig").splitlines():
        _line = _line.strip()
        if not _line or _line.startswith("#") or "=" not in _line:
            continue
        _key, _value = _line.split("=", 1)
        os.environ.setdefault(_key.strip(), _value.strip().strip("\"'"))

if os.getenv("DATABASE_URL"):
    DATABASE_URL = os.environ["DATABASE_URL"]
    if DATABASE_URL.startswith("postgresql://"):
        DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
elif os.getenv("VERCEL"):
    # Vercel's filesystem is read-only except /tmp, and /tmp does not persist between runs.
    DATABASE_URL = "sqlite:////tmp/sentinellite.db"
else:
    DATABASE_URL = f"sqlite:///{(Path(__file__).parent / 'sentinellite.db').as_posix()}"
IS_SQLITE = DATABASE_URL.startswith("sqlite")

if IS_SQLITE:
    engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
else:
    # Supabase's pooler manages connections, and its transaction mode
    # does not support prepared statements.
    engine = create_engine(DATABASE_URL, poolclass=NullPool,
                           connect_args={"prepare_threshold": None, "sslmode": "require"})
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


if IS_SQLITE:
    @event.listens_for(engine, "connect")
    def _enable_foreign_keys(dbapi_connection, _record):
        dbapi_connection.execute("PRAGMA foreign_keys=ON")


def utcnow():
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    source: Mapped[str] = mapped_column(String(10), default="ml")          # "ml" or "rule"
    score: Mapped[float] = mapped_column(Float)
    level: Mapped[str] = mapped_column(String(10), index=True)             # low/medium/high/critical
    sim_src_ip: Mapped[str] = mapped_column(String(45))                    # SIMULATED address
    flow: Mapped[dict] = mapped_column(JSON)                               # the feature values scored
    true_label: Mapped[str | None] = mapped_column(String(60), nullable=True)  # dataset ground truth, demo only
    status: Mapped[str] = mapped_column(String(20), default="new", index=True)
    explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    explanation_source: Mapped[str | None] = mapped_column(String(20), nullable=True)  # "llm" or "template"
    proposed_action: Mapped[str | None] = mapped_column(String(120), nullable=True)


class Approval(Base):
    __tablename__ = "approvals"

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id"), index=True)
    proposed_action: Mapped[str] = mapped_column(String(120))
    decision: Mapped[str] = mapped_column(String(10), default="pending")   # pending/approved/rejected
    decided_by: Mapped[str | None] = mapped_column(String(60), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    action_result: Mapped[str | None] = mapped_column(Text, nullable=True)  # what the SIMULATED action did
    rolled_back: Mapped[bool] = mapped_column(Boolean, default=False)
    rolled_back_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("alerts.id"), nullable=True, index=True)
    event: Mapped[str] = mapped_column(String(40))
    actor: Mapped[str] = mapped_column(String(60), default="system")
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)


def init_db():
    Base.metadata.create_all(engine)


def audit(session, event, alert_id=None, actor="system", detail=None):
    """Add one row to the audit log (the caller commits)."""
    session.add(AuditLog(event=event, alert_id=alert_id, actor=actor, detail=detail))
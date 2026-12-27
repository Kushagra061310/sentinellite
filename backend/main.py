"""SentinelLite API."""
import csv
import json
import os
import random
import zlib
from pathlib import Path

import numpy as np
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select
from sqlalchemy.orm import Session

import db
import detector

BASE = Path(__file__).parent
SAMPLE = BASE / "sample" / "replay_sample.csv"
RESULTS = BASE / "model" / "evaluation_results.json"

app = FastAPI(title="SentinelLite API")

frontend_url = os.getenv("FRONTEND_URL", "http://localhost:5173")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[frontend_url, "http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

_db_ready = False
_sample = None


def get_session():
    """Create the tables on first use, then hand out a database session."""
    global _db_ready
    if not _db_ready:
        db.init_db()
        _db_ready = True
    with db.SessionLocal() as session:
        yield session


def sample_rows():
    global _sample
    if _sample is None:
        with open(SAMPLE, newline="") as f:
            _sample = list(csv.DictReader(f))
    return _sample


def sim_ip(row, names):
    """The dataset has no IP addresses, so make a stable, clearly FAKE one (documentation range)."""
    h = zlib.crc32("|".join(row[n] for n in names).encode())
    return f"203.0.113.{h % 254 + 1}"


def iso(dt):
    if dt is None:
        return None
    return dt.isoformat() + ("Z" if dt.tzinfo is None else "")


def alert_out(a, full=False):
    out = {
        "id": a.id,
        "created_at": iso(a.created_at),
        "source": a.source,
        "score": round(a.score, 4),
        "level": a.level,
        "sim_src_ip": a.sim_src_ip,
        "status": a.status,
        "proposed_action": a.proposed_action,
        "explanation": a.explanation,
        "true_label_demo_only": a.true_label,
    }
    if full:
        out["flow"] = a.flow
    return out


@app.get("/")
def root():
    return {"service": "SentinelLite API", "status": "ok"}


@app.get("/api/health")
def health():
    return {"status": "healthy"}


@app.get("/api/model")
def model_info():
    """The model's settings and its honest evaluation results."""
    info = detector.info()
    info["severity_edges"] = detector.severity_edges()
    results = json.loads(RESULTS.read_text()) if RESULTS.exists() else None
    return {"model": info, "evaluation": results}


@app.post("/api/replay")
def replay(
    n: int = Query(30, ge=1, le=200),
    seed: int | None = None,
    session: Session = Depends(get_session),
):
    """Take n random flows from the replay sample, score them, and store alerts."""
    rows = sample_rows()
    chosen = random.Random(seed).sample(rows, k=min(n, len(rows)))
    names = detector.feature_names()
    scores = detector.score(np.vstack([detector.vectorise(r) for r in chosen]))

    by_level = {lv: 0 for lv in detector.LEVELS if lv != "none"}
    pending = 0
    for row, sc in zip(chosen, scores):
        level = detector.level_of(sc)
        if level == "none":
            continue
        ip = sim_ip(row, names)
        needs_approval = level in ("high", "critical")
        action = f"Block {ip} (simulated)" if needs_approval else None
        alert = db.Alert(
            score=float(sc), level=level, sim_src_ip=ip,
            flow={k: float(row[k]) for k in names},
            true_label=row["Label"],
            status="pending_approval" if needs_approval else "new",
            proposed_action=action,
        )
        session.add(alert)
        session.flush()
        db.audit(session, "alert_created", alert_id=alert.id,
                 detail={"level": level, "score": round(float(sc), 4)})
        if needs_approval:
            session.add(db.Approval(alert_id=alert.id, proposed_action=action))
            db.audit(session, "approval_requested", alert_id=alert.id, detail={"action": action})
            pending += 1
        by_level[level] += 1
    session.commit()
    return {"scored": len(chosen), "alerts_created": sum(by_level.values()),
            "by_level": by_level, "pending_approvals": pending}


@app.get("/api/alerts")
def list_alerts(
    level: str | None = None,
    status: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    session: Session = Depends(get_session),
):
    q = select(db.Alert).order_by(db.Alert.id.desc()).limit(limit)
    if level:
        q = q.where(db.Alert.level == level)
    if status:
        q = q.where(db.Alert.status == status)
    total = session.scalar(select(func.count()).select_from(db.Alert))
    return {"total": total, "alerts": [alert_out(a) for a in session.scalars(q)]}


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: int, session: Session = Depends(get_session)):
    a = session.get(db.Alert, alert_id)
    if a is None:
        raise HTTPException(status_code=404, detail="alert not found")
    return alert_out(a, full=True)
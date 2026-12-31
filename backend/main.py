"""SentinelLite API."""
import csv
import json
import os
import random
import zlib
from datetime import timedelta
from pathlib import Path
from typing import Literal

import numpy as np
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

import auth
import db
import dispatcher
import detector
import explainer
BASE = Path(__file__).parent
SAMPLE = BASE / "sample" / "replay_sample.csv"
RESULTS = BASE / "model" / "evaluation_results.json"

app = FastAPI(title="SentinelLite API", dependencies=[Depends(auth.guard)])
app.include_router(auth.router)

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
        "score": None if a.source == "rule" else round(a.score, 4),
        "level": a.level,
        "sim_src_ip": a.sim_src_ip,
        "status": a.status,
        "proposed_action": a.proposed_action,
        "explanation": a.explanation,
        "explanation_source": a.explanation_source,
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
    dispatcher.route_pending(session)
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

@app.post("/api/alerts/{alert_id}/explain")
def explain_alert(alert_id: int, session: Session = Depends(get_session)):
    a = session.get(db.Alert, alert_id)
    if a is None:
        raise HTTPException(status_code=404, detail="alert not found")
    # Reuse a saved Gemini answer; a template answer may be retried.
    if a.source != "rule" and a.explanation_source != "llm":
        used = session.scalar(
            select(func.count()).select_from(db.AuditLog).where(
                db.AuditLog.event == "alert_explained",
                db.AuditLog.ts >= db.utcnow() - timedelta(days=1)))
        vec = detector.vectorise(a.flow)
        if used < int(os.getenv("EXPLAIN_DAILY_CAP", "50")):
            result = explainer.explain(vec, a.level)
        else:
            packet = explainer.build_packet(vec, a.level)
            result = {"text": explainer.template(packet), "source": "template", "model": None}
        a.explanation = result["text"]
        a.explanation_source = result["source"]
        db.audit(session, "alert_explained", alert_id=a.id,
                 detail={"source": result["source"], "model": result["model"]})
        session.commit()
    return alert_out(a)
# ---------------------------------------------------------------- approvals and audit


class Decision(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str | None = Field(default=None, max_length=500)
    decided_by: str = Field(default="admin", max_length=60)


def approval_out(ap, alert):
    return {
        "id": ap.id,
        "alert_id": ap.alert_id,
        "proposed_action": ap.proposed_action,
        "decision": ap.decision,
        "decided_by": ap.decided_by,
        "decided_at": iso(ap.decided_at),
        "note": ap.note,
        "action_result": ap.action_result,
        "rolled_back": ap.rolled_back,
        "rolled_back_at": iso(ap.rolled_back_at),
        "alert": {
            "level": alert.level,
            "score": None if alert.source == "rule" else round(alert.score, 4),
            "sim_src_ip": alert.sim_src_ip,
            "status": alert.status,
            "created_at": iso(alert.created_at),
        },
    }


def load_approval(session, approval_id):
    ap = session.get(db.Approval, approval_id)
    if ap is None:
        raise HTTPException(status_code=404, detail="approval not found")
    return ap, session.get(db.Alert, ap.alert_id)


@app.get("/api/approvals")
def list_approvals(
    decision: Literal["pending", "approved", "rejected"] | None = None,
    limit: int = Query(50, ge=1, le=200),
    session: Session = Depends(get_session),
):
    q = (select(db.Approval, db.Alert)
         .join(db.Alert, db.Alert.id == db.Approval.alert_id)
         .order_by(db.Approval.id.desc()).limit(limit))
    if decision:
        q = q.where(db.Approval.decision == decision)
    return {"approvals": [approval_out(ap, al) for ap, al in session.execute(q).all()]}


@app.post("/api/approvals/{approval_id}/decide")
def decide(approval_id: int, body: Decision, session: Session = Depends(get_session)):
    """Approve or reject a proposed response. Approving only SIMULATES the action."""
    ap, alert = load_approval(session, approval_id)
    if ap.decision != "pending":
        raise HTTPException(status_code=409, detail=f"already {ap.decision}")
    ap.decision = body.decision
    ap.decided_by = "admin"
    ap.decided_at = db.utcnow()
    ap.note = body.note
    db.audit(session, "approval_decided", alert_id=alert.id, actor="admin",
             detail={"decision": body.decision, "note": body.note})
    if body.decision == "approved":
        ap.action_result = (f"SIMULATED: {alert.sim_src_ip} added to the block list. "
                            "No real firewall was changed.")
        alert.status = "actioned"
        db.audit(session, "action_simulated", alert_id=alert.id, actor="admin",
                 detail={"action": ap.proposed_action})
    else:
        alert.status = "rejected"
    session.commit()
    return approval_out(ap, alert)


@app.post("/api/approvals/{approval_id}/rollback")
def rollback(
    approval_id: int,
    decided_by: str = Query("admin", max_length=60),
    session: Session = Depends(get_session),
):
    """Undo an approved (simulated) action."""
    ap, alert = load_approval(session, approval_id)
    if ap.decision != "approved":
        raise HTTPException(status_code=409, detail="only approved actions can be rolled back")
    if ap.rolled_back:
        raise HTTPException(status_code=409, detail="already rolled back")
    ap.rolled_back = True
    ap.rolled_back_at = db.utcnow()
    ap.action_result = ((ap.action_result or "")
                        + f" ROLLED BACK: {alert.sim_src_ip} removed from the block list.")
    alert.status = "rolled_back"
    db.audit(session, "action_rolled_back", alert_id=alert.id, actor="admin",
             detail={"action": ap.proposed_action})
    session.commit()
    return approval_out(ap, alert)


@app.get("/api/audit")
def list_audit(
    alert_id: int | None = None,
    limit: int = Query(100, ge=1, le=500),
    session: Session = Depends(get_session),
):
    q = select(db.AuditLog).order_by(db.AuditLog.id.desc()).limit(limit)
    if alert_id is not None:
        q = q.where(db.AuditLog.alert_id == alert_id)
    return {"entries": [
        {"id": e.id, "ts": iso(e.ts), "alert_id": e.alert_id, "event": e.event,
         "actor": e.actor, "detail": e.detail}
        for e in session.scalars(q)
    ]}


import rule_api  # noqa: E402

rule_api.register(app, get_session)

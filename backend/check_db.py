"""Local check of the database layer, using a throwaway database file."""
import os
import tempfile
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
    os.environ["DATABASE_URL"] = f"sqlite:///{(Path(tmp) / 'test.db').as_posix()}"
    import db

    db.init_db()

    with db.SessionLocal() as s:
        alert = db.Alert(
            score=0.1612, level="critical", sim_src_ip="10.20.30.40",
            flow={"Flow Duration": 1234, "Destination Port": 80},
            true_label="DoS Hulk", proposed_action="Block 10.20.30.40 (simulated)",
        )
        s.add(alert)
        s.flush()
        db.audit(s, "alert_created", alert_id=alert.id, detail={"level": "critical"})
        s.add(db.Approval(alert_id=alert.id, proposed_action=alert.proposed_action))
        s.commit()

    with db.SessionLocal() as s:
        a = s.scalars(select(db.Alert)).one()
        ap = s.scalars(select(db.Approval)).one()
        log = s.scalars(select(db.AuditLog)).one()
        print("alert:    ", a.id, a.level, a.status, a.sim_src_ip, a.flow["Destination Port"])
        print("approval: ", ap.alert_id, ap.decision, ap.rolled_back)
        print("audit:    ", log.event, log.alert_id, log.actor, log.detail)

        ap.decision = "approved"
        ap.decided_by = "admin"
        ap.decided_at = db.utcnow()
        ap.action_result = "Simulated: 10.20.30.40 added to block list"
        db.audit(s, "action_approved", alert_id=a.id, actor="admin")
        s.commit()

    with db.SessionLocal() as s:
        print("after update:", s.scalars(select(db.Approval)).one().decision,
              "| audit rows:", len(s.scalars(select(db.AuditLog)).all()))

    try:
        with db.SessionLocal() as s:
            s.add(db.Approval(alert_id=999, proposed_action="orphan"))
            s.commit()
        print("foreign key check: FAILED (orphan row was accepted)")
    except IntegrityError:
        print("foreign key check: OK (orphan row rejected)")

    db.engine.dispose()
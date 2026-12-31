"""API route that turns rule hits on the SIMULATED login logs into alerts."""
import csv

from fastapi import Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

import db
import dispatcher
import rules


def register(app, get_session):
    @app.post("/api/logins/replay")
    def replay_logins(session: Session = Depends(get_session)):
        existing = session.scalar(
            select(func.count()).select_from(db.Alert).where(db.Alert.source == "rule"))
        if existing:  # the log file is fixed, so a second run would only duplicate alerts
            return {"alerts_created": 0, "already_present": existing, "pending_approvals": 0}

        with open(rules.LOGS, newline="") as f:
            found = rules.detect(list(csv.DictReader(f)))
        pending = 0
        for hit in found:
            ip = hit["src_ip"]
            needs_approval = hit["level"] in ("high", "critical")
            action = f"Block {ip} (simulated)" if needs_approval else None
            alert = db.Alert(
                source="rule", score=0.0, level=hit["level"], sim_src_ip=ip, flow=hit,
                status="pending_approval" if needs_approval else "new",
                proposed_action=action, explanation_source="template",
                explanation=(f"Rule {hit['rule']} (MITRE ATT&CK {hit['technique']}): "
                             f"{hit['detail']}. Account: {hit['username']}. "
                             "Based on SIMULATED logs; a rule match is not proof of an attack."))
            session.add(alert)
            session.flush()
            db.audit(session, "alert_created", alert_id=alert.id,
                     detail={"rule": hit["rule"], "level": hit["level"]})
            if needs_approval:
                session.add(db.Approval(alert_id=alert.id, proposed_action=action))
                db.audit(session, "approval_requested", alert_id=alert.id,
                         detail={"action": action})
                pending += 1
        session.commit()
        dispatcher.route_pending(session)
        return {"alerts_created": len(found), "already_present": 0, "pending_approvals": pending}
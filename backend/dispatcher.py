"""Routes alerts awaiting approval: tries n8n, falls back to internal routing.

Routing only labels the review queue. It never approves or blocks anything.
"""
import base64
import hashlib
import hmac
import json
import os
import time
import urllib.request

from sqlalchemy import select

import db

ROUTES = ("urgent_review", "standard_review")


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_token(secret):
    """HS256 JSON Web Token that expires after 60 seconds."""
    now = int(time.time())
    parts = [_b64(json.dumps(p).encode()) for p in
             ({"alg": "HS256", "typ": "JWT"}, {"iss": "sentinellite", "iat": now, "exp": now + 60})]
    signing = ".".join(parts)
    return signing + "." + _b64(hmac.new(secret.encode(), signing.encode(), hashlib.sha256).digest())


def ask_n8n(alert):
    """Return the route chosen by n8n, or raise if it can't be trusted or reached."""
    url, secret = os.getenv("N8N_WEBHOOK_URL"), os.getenv("N8N_WEBHOOK_SECRET")
    if not url or not secret:
        raise RuntimeError("n8n not configured")
    req = urllib.request.Request(
        url, data=json.dumps({"alert_id": alert.id, "level": alert.level}).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {make_token(secret)}"})
    with urllib.request.urlopen(req, timeout=4) as res:
        reply = json.loads(res.read())
    if reply.get("alert_id") != alert.id or reply.get("route") not in ROUTES:
        raise ValueError("unexpected reply")
    return reply["route"]


def route_pending(session, limit=20):
    """Route pending alerts that have no route yet. Never raises into the caller."""
    try:
        done = select(db.AuditLog.alert_id).where(
            db.AuditLog.event == "alert_routed", db.AuditLog.alert_id.is_not(None))
        alerts = session.scalars(select(db.Alert).where(
            db.Alert.status == "pending_approval", db.Alert.id.not_in(done))
            .order_by(db.Alert.id.desc()).limit(limit)).all()
        n8n_up = True
        for alert in alerts:
            route, actor, reason = None, "n8n", None
            if n8n_up:
                try:
                    route = ask_n8n(alert)
                except Exception as e:  # one failure: don't wait on n8n for the rest
                    n8n_up, reason = False, type(e).__name__
            if route is None:
                route = "urgent_review" if alert.level == "critical" else "standard_review"
                actor = "fallback"
            db.audit(session, "alert_routed", alert_id=alert.id, actor=actor,
                     detail={"route": route, "n8n_error": reason})
        session.commit()
    except Exception as e:
        session.rollback()
        print("routing skipped:", type(e).__name__)
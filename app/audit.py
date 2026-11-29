from flask import request, session
from app.models import AuditLog, db


def log_event(event_type: str, target_resource: str, details: str = "", actor_id=None, actor_role=None) -> None:
    """Write an immutable security event record to the audit log table (STRIDE T-03)."""
    resolved_actor_id = actor_id if actor_id is not None else session.get("user_id")
    resolved_role = actor_role if actor_role is not None else session.get("user_role", "anonymous")
    ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")[:45]

    entry = AuditLog(
        actor_id=resolved_actor_id,
        actor_role=resolved_role,
        event_type=event_type,
        target_resource=target_resource,
        details=details[:255],
        ip_address=ip_addr,
    )
    db.session.add(entry)
    db.session.commit()

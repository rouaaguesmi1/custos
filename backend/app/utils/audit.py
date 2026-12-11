from sqlalchemy.orm import Session

from app.models import AuditLog


def record(db: Session, actor: str, action: str, target: str, details: str = "") -> None:
    db.add(AuditLog(actor=actor, action=action, target=target, details=details))

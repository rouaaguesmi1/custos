from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import SessionLocal, init_db
from app.detection import generator
from app.detection.engine import run_detection
from app.intel.knowledge import seed_indicators
from app.models import SecurityEvent
from app.utils.audit import record


def seed(db: Session) -> None:
    seed_indicators(db)
    if db.scalar(select(SecurityEvent.id).limit(1)):
        return
    db.add_all(SecurityEvent(**e) for e in generator.history())
    record(db, "system", "data.seeded", "events", "Synthetic seven-day history")
    db.commit()
    run_detection(db)


if __name__ == "__main__":
    init_db()
    with SessionLocal() as session:
        seed(session)
    print("CUSTOS database ready")

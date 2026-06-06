from sqlalchemy import Column
from sqlalchemy import Integer
from sqlalchemy import String
from sqlalchemy import DateTime
from sqlalchemy import JSON

from datetime import datetime

from app.db.database import Base


class ScanHistory(Base):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True)

    target_url = Column(String, nullable=False)

    score = Column(Integer)

    risk_level = Column(String)

    created_at = Column(
        DateTime,
        default=datetime.utcnow,
    )

    results = Column(JSON)
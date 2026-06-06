from app.db.database import SessionLocal
from app.db.models import ScanHistory


def normalize_url(url: str) -> str:
    return url.strip().rstrip("/")


def save_scan(
    url: str,
    score: int,
    risk_level: str,
    results: dict,
):
    db = SessionLocal()

    try:
        record = ScanHistory(
            target_url=normalize_url(url),
            score=score,
            risk_level=risk_level,
            results=results,
        )

        db.add(record)
        db.commit()
        db.refresh(record)

        return record

    finally:
        db.close()


def get_scan_history(limit: int = 20):
    db = SessionLocal()

    try:
        records = (
            db.query(ScanHistory)
            .order_by(ScanHistory.created_at.desc())
            .all()
        )

        seen_urls = set()
        unique_records = []

        for record in records:
            normalized_url = normalize_url(record.target_url)

            if normalized_url in seen_urls:
                continue

            seen_urls.add(normalized_url)
            unique_records.append(record)

            if len(unique_records) >= limit:
                break

        return [
            {
                "id": record.id,
                "target_url": record.target_url,
                "score": record.score,
                "risk_level": record.risk_level,
                "created_at": record.created_at.isoformat(),
            }
            for record in unique_records
        ]

    finally:
        db.close()


def get_scan_statistics():
    db = SessionLocal()

    try:
        records = db.query(ScanHistory).all()

        if not records:
            return {
                "total_scans": 0,
                "average_score": 0,
                "highest_score": 0,
                "lowest_score": 0,
                "risk_distribution": {},
            }

        scores = [
            record.score
            for record in records
            if record.score is not None
        ]

        risk_distribution = {}

        for record in records:
            risk = record.risk_level or "Unknown"
            risk_distribution[risk] = risk_distribution.get(risk, 0) + 1

        return {
            "total_scans": len(records),
            "average_score": round(sum(scores) / len(scores)) if scores else 0,
            "highest_score": max(scores) if scores else 0,
            "lowest_score": min(scores) if scores else 0,
            "risk_distribution": risk_distribution,
        }

    finally:
        db.close()
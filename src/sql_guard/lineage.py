from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from .validator import ValidationResult


@dataclass(frozen=True)
class LineageRecord:
    timestamp_utc: str
    trace_id: str
    actor_id: str
    question_hash: str
    sql_hash: str
    allowed: bool
    reason: str
    tables: list[str]
    columns: list[str]
    rewritten_sql: str | None
    row_count: int | None = None
    execution_ms: float | None = None


def hash_text(value: str) -> str:
    normalized = " ".join(value.strip().split()).lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


class JsonlLineageLogger:
    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(
        self,
        *,
        trace_id: str,
        actor_id: str,
        question_hash: str,
        result: ValidationResult,
        row_count: int | None = None,
        execution_ms: float | None = None,
    ) -> LineageRecord:
        record = LineageRecord(
            timestamp_utc=datetime.now(UTC).isoformat(),
            trace_id=trace_id,
            actor_id=actor_id,
            question_hash=question_hash,
            sql_hash=result.sql_hash,
            allowed=result.allowed,
            reason=result.reason,
            tables=list(result.referenced_tables),
            columns=list(result.referenced_columns),
            rewritten_sql=result.rewritten_sql if result.allowed else None,
            row_count=row_count,
            execution_ms=execution_ms,
        )
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(record), sort_keys=True) + "\n")
        return record

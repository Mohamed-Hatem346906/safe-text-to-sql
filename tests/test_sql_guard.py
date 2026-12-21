from __future__ import annotations

import json
from pathlib import Path

import pytest

from sql_guard import (
    JsonlLineageLogger,
    PolicyConfig,
    hash_text,
    validate_and_rewrite_sql,
)

POLICY = PolicyConfig(
    allowed_tables=frozenset({"orders", "customers", "order_items"}),
    blocked_columns=frozenset({"password_hash", "ssn", "iban"}),
    max_limit=250,
    dialect="postgres",
)


def test_allows_cte_and_injects_limit() -> None:
    sql = """
    WITH recent AS (
        SELECT customer_id, total_eur FROM orders WHERE status = 'paid'
    )
    SELECT customer_id, SUM(total_eur) AS spend FROM recent GROUP BY customer_id
    """
    res = validate_and_rewrite_sql(sql, POLICY)
    assert res.allowed is True
    assert res.reason == "ok"
    assert res.referenced_tables == ("orders",)
    assert res.rewritten_sql is not None
    assert "LIMIT 250" in res.rewritten_sql.upper()


@pytest.mark.parametrize(
    "bad_sql,expected_reason_prefix",
    [
        ("DELETE FROM orders WHERE id = 1", "non_select_statement"),
        ("DROP TABLE customers", "non_select_statement"),
        ("SELECT 1; DROP TABLE orders", "multi_statement_rejected"),
        ("SELECT * FROM users", "disallowed_tables:users"),
        ("SELECT id, password_hash FROM customers", "blocked_columns:password_hash"),
        ("SELECT id FROM orders LIMIT 5000", "limit_out_of_bounds:5000"),
        ("SELECT id FROM orders LIMIT ALL", "non_literal_limit_rejected"),
        ("WITH cte AS (DELETE FROM orders RETURNING *) SELECT * FROM cte", "forbidden_node:Delete"),
        ("SELECT * FROM (", "parse_error"),
    ],
)
def test_blocks_unsafe_queries(bad_sql: str, expected_reason_prefix: str) -> None:
    res = validate_and_rewrite_sql(bad_sql, POLICY)
    assert res.allowed is False
    assert res.reason.startswith(expected_reason_prefix)
    assert res.rewritten_sql is None


def test_lineage_logger_writes_jsonl_without_leaking_blocked_sql(tmp_path: Path) -> None:
    log_file = tmp_path / "lineage.jsonl"
    logger = JsonlLineageLogger(log_file)

    blocked = validate_and_rewrite_sql("SELECT ssn FROM customers", POLICY)
    q_hash = hash_text("show customer ssn")
    rec = logger.log(
        trace_id="tr-101",
        actor_id="analyst-1",
        question_hash=q_hash,
        result=blocked,
    )

    assert rec.allowed is False
    assert rec.rewritten_sql is None

    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["trace_id"] == "tr-101"
    assert payload["reason"] == "blocked_columns:ssn"
    assert payload["rewritten_sql"] is None

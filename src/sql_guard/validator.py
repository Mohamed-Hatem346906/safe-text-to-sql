from __future__ import annotations

import hashlib
from dataclasses import dataclass

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

FORBIDDEN_EXPRESSIONS = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Drop,
    exp.Alter,
    exp.Create,
    exp.TruncateTable,
    exp.Command,
    exp.Grant,
    exp.Revoke,
    exp.Copy,
)


@dataclass(frozen=True)
class PolicyConfig:
    allowed_tables: frozenset[str]
    blocked_columns: frozenset[str] = frozenset({"password_hash", "ssn", "api_key"})
    max_limit: int = 1000
    dialect: str = "postgres"


@dataclass(frozen=True)
class ValidationResult:
    allowed: bool
    reason: str
    sql_hash: str
    referenced_tables: tuple[str, ...]
    referenced_columns: tuple[str, ...]
    rewritten_sql: str | None = None


def compute_sql_hash(sql: str) -> str:
    normalized = " ".join(sql.strip().split()).lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def validate_and_rewrite_sql(sql: str, policy: PolicyConfig) -> ValidationResult:
    sql_hash = compute_sql_hash(sql)

    if not sql or not sql.strip():
        return ValidationResult(False, "empty_query", sql_hash, (), ())

    try:
        statements = sqlglot.parse(sql, read=policy.dialect)
    except (ParseError, ValueError) as exc:
        return ValidationResult(False, f"parse_error:{type(exc).__name__}", sql_hash, (), ())

    statements = [s for s in statements if s is not None]
    if len(statements) != 1:
        return ValidationResult(False, "multi_statement_rejected", sql_hash, (), ())

    stmt = statements[0]
    if not isinstance(stmt, (exp.Select, exp.Union)):
        return ValidationResult(False, f"non_select_statement:{type(stmt).__name__}", sql_hash, (), ())

    for node in stmt.walk():
        if isinstance(node, FORBIDDEN_EXPRESSIONS):
            return ValidationResult(False, f"forbidden_node:{type(node).__name__}", sql_hash, (), ())

    cte_names = {
        cte.alias.lower()
        for cte in stmt.find_all(exp.CTE)
        if cte.alias
    }

    tables = sorted({
        t.name.lower()
        for t in stmt.find_all(exp.Table)
        if t.name and t.name.lower() not in cte_names
    })

    disallowed_tables = [t for t in tables if t not in policy.allowed_tables]
    if disallowed_tables:
        return ValidationResult(
            False,
            f"disallowed_tables:{','.join(disallowed_tables)}",
            sql_hash,
            tuple(tables),
            (),
        )

    columns = sorted({
        c.name.lower()
        for c in stmt.find_all(exp.Column)
        if c.name
    })
    blocked_hits = [c for c in columns if c in policy.blocked_columns]
    if blocked_hits:
        return ValidationResult(
            False,
            f"blocked_columns:{','.join(blocked_hits)}",
            sql_hash,
            tuple(tables),
            tuple(columns),
        )

    rewritten_stmt = stmt.copy()
    if isinstance(rewritten_stmt, exp.Select):
        limit_node = rewritten_stmt.args.get("limit")
        if limit_node is None:
            rewritten_stmt.set("limit", exp.Limit(expression=exp.Literal.number(policy.max_limit)))
        else:
            try:
                current_limit = int(limit_node.expression.name)
            except (AttributeError, ValueError):
                return ValidationResult(
                    False,
                    "non_literal_limit_rejected",
                    sql_hash,
                    tuple(tables),
                    tuple(columns),
                )
            if current_limit <= 0 or current_limit > policy.max_limit:
                return ValidationResult(
                    False,
                    f"limit_out_of_bounds:{current_limit}",
                    sql_hash,
                    tuple(tables),
                    tuple(columns),
                )

    rewritten_sql = rewritten_stmt.sql(dialect=policy.dialect)
    return ValidationResult(
        allowed=True,
        reason="ok",
        sql_hash=sql_hash,
        referenced_tables=tuple(tables),
        referenced_columns=tuple(columns),
        rewritten_sql=rewritten_sql,
    )

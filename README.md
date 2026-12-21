# safe-text-to-sql

AST-based SQL guard and audit-safe lineage logger (`sql_guard`) for LLM-generated analytics queries.

## Architecture

- **AST Policy Validation & Rewriting (`src/sql_guard/validator.py`)**: Parses queries via `sqlglot` (`postgres` dialect by default), enforces single-statement read-only `SELECT`/`UNION` trees, rejects forbidden DML/DDL/utility AST nodes (including inside CTEs), checks table allowlists (ignoring CTE aliases), blocks restricted columns, and enforces literal `LIMIT` bounds (injecting `max_limit` when omitted).
- **Redaction-Safe JSONL Lineage (`src/sql_guard/lineage.py`)**: Computes SHA-256 hashes for normalized prompts and SQL, appends `LineageRecord` entries as sorted JSON lines, and omits `rewritten_sql` whenever a query is blocked.
- **CI Gate (`.github/workflows/ci.yml`)**: Runs `ruff check src tests` and `pytest -q` on pushes and pull requests to `main`.

## Quickstart

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
ruff check src tests
pytest -q

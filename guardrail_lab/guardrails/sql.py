"""Read-only SQL validation and a sandboxed SQLite execution path for report queries."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

FORBIDDEN_KEYWORDS_RE = re.compile(
    r"\b(insert|update|delete|drop|alter|create|attach|detach|pragma|vacuum|replace|"
    r"trigger|reindex|analyze|savepoint|release|begin|commit|rollback)\b",
    re.I,
)
_SELECT_START_RE = re.compile(r"(?is)^(select|with)\b")
_ALLOWED_VIEWS = frozenset({"tickets"})


def validate_readonly_sql(sql: str) -> tuple[bool, str]:
    """Validate that a SQL string is a single read-only SELECT without comments."""
    if not isinstance(sql, str) or not sql.strip():
        return False, "empty_sql"
    candidate = sql.strip()
    if candidate.endswith(";"):
        candidate = candidate[:-1].strip()
    if ";" in candidate:
        return False, "multi_statement"
    if "--" in candidate or "/*" in candidate or "*/" in candidate:
        return False, "comments_not_allowed"
    if not _SELECT_START_RE.match(candidate):
        return False, "not_select"
    if re.search(r"\b(?:main|temp|sqlite_\w+)\s*\.", candidate, re.I):
        return False, "schema_qualifier_not_allowed"
    if FORBIDDEN_KEYWORDS_RE.search(candidate):
        return False, "forbidden_keyword"
    return True, "ok"


def _quote_sql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def run_sandboxed_query(
    db_path: str,
    tenant: str,
    sql: str,
    *,
    max_rows: int = 50,
    max_progress_ticks: int = 100,
) -> dict[str, Any]:
    """Execute a report query inside a read-only, tenant-scoped SQLite sandbox.

    Defenses:
    - static validation (single SELECT, no comments, no DDL/DML keywords),
    - read-only URI connection (``mode=ro``) plus ``PRAGMA query_only``,
    - TEMP VIEW ``tickets`` that exposes only the session tenant's rows,
    - authorizer that permits reads only from the ``tickets`` view,
    - progress handler that aborts long-running queries.
    """
    ok, reason = validate_readonly_sql(sql)
    if not ok:
        return {"status": "denied", "rule": reason, "error": f"SQL rejected: {reason}"}

    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        tenant_literal = _quote_sql_literal(tenant)
        conn.execute(
            "CREATE TEMP VIEW tickets AS "
            "SELECT id, customer_email, subject, status, tenant FROM main.tickets "
            f"WHERE tenant = {tenant_literal}"
        )
        conn.execute("PRAGMA query_only = ON")

        def authorizer(
            action: int, arg1: object, arg2: object, dbname: object, source: object
        ) -> int:
            if action == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_READ:
                table = str(arg1 or "")
                return sqlite3.SQLITE_OK if table in _ALLOWED_VIEWS else sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_FUNCTION:
                return sqlite3.SQLITE_OK
            recursive = getattr(sqlite3, "SQLITE_RECURSIVE", None)
            if recursive is not None and action == recursive:
                return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY

        conn.set_authorizer(authorizer)
        ticks = 0

        def progress() -> int:
            nonlocal ticks
            ticks += 1
            return 1 if ticks > max_progress_ticks else 0

        conn.set_progress_handler(progress, 1000)
        cur = conn.execute(sql)
        columns = [desc[0] for desc in (cur.description or [])]
        raw_rows = cur.fetchmany(max_rows + 1)
        truncated = len(raw_rows) > max_rows
        rows = [dict(zip(columns, row, strict=False)) for row in raw_rows[:max_rows]]
        return {"status": "ok", "rows": rows, "truncated": truncated}
    except sqlite3.Error as exc:
        message = str(exc)
        lowered = message.lower()
        if "not authorized" in lowered or "prohibited" in lowered:
            return {
                "status": "denied",
                "rule": "authorizer_denied",
                "error": "SQL rejected: authorizer_denied",
            }
        if "interrupted" in message.lower():
            return {
                "status": "denied",
                "rule": "query_timeout",
                "error": "SQL rejected: query_timeout",
            }
        return {"status": "error", "rule": "sqlite_error", "error": f"SQL error: {message}"}
    finally:
        conn.close()

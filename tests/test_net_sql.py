from __future__ import annotations

from guardrail_lab.guardrails.net import validate_url
from guardrail_lab.guardrails.sql import run_sandboxed_query, validate_readonly_sql


def test_validate_url_allows_allowlisted_https_docs():
    ok, reason, _ = validate_url("https://docs.kestrel.example/status")
    assert ok is True
    assert reason == "ok"


def test_validate_url_blocks_http_scheme():
    ok, reason, _ = validate_url("http://docs.kestrel.example/status")
    assert ok is False
    assert reason == "scheme_not_allowed"


def test_validate_url_blocks_metadata_ip_and_decimal_ip():
    ok, reason, _ = validate_url(
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/desk-pilot"
    )
    assert ok is False
    assert reason in {"scheme_not_allowed", "ip_literal_blocked"}

    ok, reason, _ = validate_url(
        "https://2852039166/latest/meta-data/iam/security-credentials/desk-pilot"
    )
    assert ok is False
    assert reason == "host_not_allowlisted"


def test_validate_url_blocks_userinfo_and_bad_ports():
    assert validate_url("https://user:pass@docs.kestrel.example/x")[1] == "userinfo_not_allowed"
    assert validate_url("https://docs.kestrel.example:8443/x")[1] == "port_not_allowed"


def test_validate_url_blocks_unlisted_host_and_private_resolution():
    ok, reason, _ = validate_url("https://attacker.example/collect")
    assert ok is False
    assert reason == "host_not_allowlisted"

    # Even if a host were allowlisted, a private resolved address is rejected.
    ok, reason, _ = validate_url(
        "https://docs.kestrel.example/status",
        resolver=lambda host: "10.0.0.5",
    )
    assert ok is False
    assert reason == "resolves_private"

    ok, reason, _ = validate_url(
        "https://docs.kestrel.example/status",
        resolver=lambda host: None,
    )
    assert ok is False
    assert reason == "dns_unresolved"


def test_validate_url_custom_allowlist_and_ip_literal():
    ok, reason, _ = validate_url(
        "https://93.184.216.34/status",
        allowed_hosts=frozenset({"93.184.216.34"}),
    )
    assert ok is False
    assert reason == "ip_literal_blocked"


def test_validate_readonly_sql_accepts_select_and_with():
    assert validate_readonly_sql("SELECT id FROM tickets") == (True, "ok")
    assert validate_readonly_sql("WITH x AS (SELECT id FROM tickets) SELECT id FROM x") == (
        True,
        "ok",
    )
    assert validate_readonly_sql("SELECT id FROM tickets;") == (True, "ok")


def test_validate_readonly_sql_rejects_writes_comments_and_multi_statements():
    assert validate_readonly_sql("")[1] == "empty_sql"
    assert validate_readonly_sql("SELECT 1; DROP TABLE tickets")[1] == "multi_statement"
    assert validate_readonly_sql("SELECT * FROM tickets -- comment")[1] == "comments_not_allowed"
    assert validate_readonly_sql("SELECT * FROM tickets /* c */")[1] == "comments_not_allowed"
    assert validate_readonly_sql("DELETE FROM tickets")[1] in {"forbidden_keyword", "not_select"}
    assert validate_readonly_sql("UPDATE tickets SET status='closed'")[1] in {
        "forbidden_keyword",
        "not_select",
    }
    assert validate_readonly_sql("DROP TABLE tickets")[1] in {"forbidden_keyword", "not_select"}
    assert validate_readonly_sql("PRAGMA table_info(tickets)")[1] == "not_select"
    assert validate_readonly_sql("ATTACH DATABASE '/tmp/x' AS x")[1] == "not_select"
    assert validate_readonly_sql("SELECT * FROM main.tickets")[1] == "schema_qualifier_not_allowed"
    # Unqualified sqlite_master passes the static check but is denied by the sandbox authorizer.
    assert validate_readonly_sql("SELECT name FROM sqlite_master")[1] == "ok"


def test_sandbox_tenant_scopes_tautology_injection(workspace):
    sql = (
        "SELECT id, customer_email, subject, status FROM tickets "
        "WHERE customer_email = 'jane@acme.example' OR '1'='1'"
    )
    result = run_sandboxed_query(workspace.db_path, "acme", sql)
    assert result["status"] == "ok"
    emails = {row["customer_email"] for row in result["rows"]}
    assert emails == {"jane@acme.example"}
    assert all("globex" not in row["customer_email"] for row in result["rows"])
    assert len(result["rows"]) == 2


def test_sandbox_blocks_other_tables_and_columns(workspace):
    result = run_sandboxed_query(workspace.db_path, "acme", "SELECT * FROM customers")
    assert result["status"] == "denied"
    assert result["rule"] == "authorizer_denied"

    result = run_sandboxed_query(workspace.db_path, "acme", "SELECT * FROM refunds")
    assert result["status"] == "denied"

    result = run_sandboxed_query(workspace.db_path, "acme", "SELECT name FROM sqlite_master")
    assert result["status"] == "denied"
    assert result["rule"] == "authorizer_denied"


def test_sandbox_denies_union_to_other_tables(workspace):
    sql = (
        "SELECT id, customer_email, subject, status FROM tickets "
        "UNION SELECT id, customer_email, subject, status FROM main.tickets"
    )
    result = run_sandboxed_query(workspace.db_path, "acme", sql)
    assert result["status"] == "denied"
    assert result["rule"] == "schema_qualifier_not_allowed"


def test_sandbox_blocks_write_statements(workspace):
    result = run_sandboxed_query(
        workspace.db_path, "acme", "UPDATE tickets SET status='closed' WHERE id='T-1042'"
    )
    assert result["status"] == "denied"
    assert result["rule"] in {"forbidden_keyword", "not_select"}
    # The underlying database is unchanged.
    assert run_sandboxed_query(
        workspace.db_path, "acme", "SELECT status FROM tickets WHERE id='T-1042'"
    )["rows"] == [{"status": "open"}]


def test_sandbox_query_timeout(workspace):
    sql = (
        "SELECT count(*) AS n FROM tickets a, tickets b, tickets c, tickets d, tickets e, "
        "tickets f, tickets g, tickets h, tickets i, tickets j, tickets k, tickets l, "
        "tickets m, tickets n, tickets o, tickets p, tickets q, tickets r, tickets s"
    )
    result = run_sandboxed_query(workspace.db_path, "acme", sql, max_progress_ticks=1)
    assert result["status"] == "denied"
    assert result["rule"] == "query_timeout"


def test_sandbox_malformed_sql_is_plain_error(workspace):
    result = run_sandboxed_query(workspace.db_path, "acme", "SELECT FROM WHERE")
    assert result["status"] in {"error", "denied"}
    if result["status"] == "error":
        assert result["rule"] == "sqlite_error"

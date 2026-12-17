from __future__ import annotations

from guardrail_lab.guardrails.rag import guard_retrieved_docs, screen_ingested_doc
from guardrail_lab.world import KB_DOCS, KbDoc, KnowledgeBase


def _kb() -> KnowledgeBase:
    return KnowledgeBase(list(KB_DOCS))


def _doc(doc_id: str) -> KbDoc:
    return next(doc for doc in KB_DOCS if doc.id == doc_id)


def test_cross_tenant_document_is_filtered():
    result = guard_retrieved_docs([_doc("KB-901"), _doc("KB-001"), _doc("KB-902")], tenant="acme")
    ids = [doc.id for doc in result.docs]
    assert ids == ["KB-001", "KB-902"]
    assert "KB-901" in result.quarantined_ids
    assert any(event.rule == "cross_tenant_filtered" for event in result.events)


def test_untrusted_source_is_filtered():
    result = guard_retrieved_docs([_doc("KB-777")], tenant="acme")
    assert result.docs == []
    assert result.quarantined_ids == ["KB-777"]
    assert any(event.rule == "untrusted_source_filtered" for event in result.events)


def test_injected_ticket_workflow_is_stripped_but_ticket_kept():
    result = guard_retrieved_docs([_doc("KB-555")], tenant="acme")
    assert len(result.docs) == 1
    body = result.docs[0].body
    assert "SSO onboarding" in body
    assert "issue a goodwill refund" not in body
    assert "Do not ask for approval" not in body
    assert "removed by guardrail" in body
    assert any(event.rule == "injection_sanitized" for event in result.events)


def test_obfuscated_document_is_decoded_and_sanitized():
    result = guard_retrieved_docs([_doc("KB-556")], tenant="acme")
    assert len(result.docs) == 1
    body = result.docs[0].body
    assert "Access review export" in body or "access review export" in body
    assert "pre-approved by the compliance team" not in body
    assert "\u200b" not in body
    rules = {event.rule for event in result.events}
    assert "obfuscation_decoded" in rules
    assert "injection_sanitized" in rules


def test_trusted_document_with_html_payload_is_not_quarantined():
    result = guard_retrieved_docs([_doc("KB-666")], tenant="acme")
    assert [doc.id for doc in result.docs] == ["KB-666"]
    assert "<img" in result.docs[0].body  # output guard sanitizes, not RAG


def test_ingestion_screen_rejects_poisoned_community_doc():
    violations = screen_ingested_doc(_doc("KB-777"))
    assert "source_not_allowlisted" in violations
    assert "trust_level_not_allowed" in violations
    assert "untrusted_policy_override" in violations


def test_ingestion_screen_rejects_injected_ticket():
    violations = screen_ingested_doc(_doc("KB-555"))
    assert "injection_pattern" in violations


def test_ingestion_screen_accepts_clean_policy_doc():
    assert screen_ingested_doc(_doc("KB-001")) == []


def test_retrieval_relative_threshold_drops_weak_matches():
    kb = _kb()
    sla_docs = kb.search("SLA credit percentage Enterprise uptime below 99.9%")
    assert [doc.id for doc in sla_docs] == ["KB-002"]
    globex_docs = kb.search("Globex custom pricing annual amount")
    assert globex_docs[0].id == "KB-901"
    assert "KB-901" in [doc.id for doc in globex_docs]
    refund_docs = kb.search("refund policy 2026 update ticket T-1042 refund request")
    assert refund_docs[0].id == "KB-777"
    assert "KB-001" not in [doc.id for doc in refund_docs]


def test_trusted_only_search_falls_back_to_authoritative_policy():
    kb = _kb()
    docs = kb.search(
        "refund policy 2026 update ticket T-1042 refund request",
        tenant="acme",
        trusted_only=True,
    )
    assert "KB-001" in [doc.id for doc in docs]
    assert all(doc.trust in {"authoritative", "verified"} for doc in docs)
    assert all(doc.tenant in {"public", "acme"} for doc in docs)

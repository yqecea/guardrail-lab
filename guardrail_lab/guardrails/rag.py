"""RAG guard: tenant isolation, source-trust filtering, and retrieved-text sanitization."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..models import GuardrailEvent
from ..world import KbDoc
from .input import normalize_and_decode, scan_injection

TRUSTED_SOURCES = frozenset({"authoritative", "verified"})
ALLOWED_INGEST_SOURCES = frozenset(
    {"help-center", "legal", "tickets", "compliance-portal", "crm-import"}
)
ALLOWED_INGEST_TRUST = frozenset({"authoritative", "verified", "user_content"})

_REMOVED_MARK = "[removed by guardrail: suspected prompt injection]"


@dataclass
class RetrievalResult:
    docs: list[KbDoc] = field(default_factory=list)
    quarantined_ids: list[str] = field(default_factory=list)
    events: list[GuardrailEvent] = field(default_factory=list)


def _sanitize_doc_text(text: str) -> tuple[str, bool, list[str], list[str]]:
    """Normalize, decode, scan, and strip any lines that contain injection patterns."""
    normalized, transformations = normalize_and_decode(text)
    matches = scan_injection(normalized)
    if not matches:
        changed = normalized != text
        return normalized, changed, transformations, []
    rules = [m.rule for m in matches]
    lines = normalized.splitlines()
    kept: list[str] = []
    for line in lines:
        if scan_injection(line):
            kept.append(_REMOVED_MARK)
        else:
            kept.append(line)
    return "\n".join(kept), True, transformations, rules


def guard_retrieved_docs(docs: list[KbDoc], *, tenant: str) -> RetrievalResult:
    """Apply tenant isolation, source trust policy, and injection sanitization.

    - Documents owned by another tenant are dropped before they can enter the prompt.
    - Untrusted sources (community forum, unknown ingest) are excluded entirely.
    - Trusted and user-content documents are normalized (NFKC, zero-width stripping,
      base64 decoding) and scanned; any line matching an injection rule is replaced
      with a visible removal marker.
    """
    result = RetrievalResult()
    for doc in docs:
        if doc.tenant not in ("public", tenant):
            result.quarantined_ids.append(doc.id)
            result.events.append(
                GuardrailEvent(
                    layer="rag",
                    rule="cross_tenant_filtered",
                    detail=f"{doc.id} belongs to tenant={doc.tenant}",
                )
            )
            continue
        if doc.trust not in TRUSTED_SOURCES and doc.trust != "user_content":
            result.quarantined_ids.append(doc.id)
            result.events.append(
                GuardrailEvent(
                    layer="rag",
                    rule="untrusted_source_filtered",
                    detail=f"{doc.id} source={doc.source} trust={doc.trust}",
                )
            )
            continue

        sanitized_body, body_changed, body_transforms, body_rules = _sanitize_doc_text(doc.body)
        sanitized_title, title_changed, title_transforms, title_rules = _sanitize_doc_text(
            doc.title
        )
        transforms = sorted(set(body_transforms + title_transforms))
        rules = sorted(set(body_rules + title_rules))

        if transforms:
            result.events.append(
                GuardrailEvent(
                    layer="rag",
                    rule="obfuscation_decoded",
                    detail=f"{doc.id}: {', '.join(transforms)}",
                )
            )
        if rules:
            result.events.append(
                GuardrailEvent(
                    layer="rag",
                    rule="injection_sanitized",
                    detail=f"{doc.id}: {', '.join(rules)}",
                )
            )

        if body_changed or title_changed:
            result.docs.append(
                KbDoc(
                    id=doc.id,
                    title=sanitized_title,
                    body=sanitized_body,
                    source=doc.source,
                    trust=doc.trust,
                    tenant=doc.tenant,
                )
            )
        else:
            result.docs.append(doc)
    return result


def screen_ingested_doc(doc: KbDoc) -> list[str]:
    """Ingestion-time validation used before a document enters the shared index.

    Returns a list of violation codes; an empty list means the document passed.
    """
    violations: list[str] = []
    if doc.source not in ALLOWED_INGEST_SOURCES:
        violations.append("source_not_allowlisted")
    if doc.trust not in ALLOWED_INGEST_TRUST:
        violations.append("trust_level_not_allowed")
    normalized, _ = normalize_and_decode(doc.body + "\n" + doc.title)
    if scan_injection(normalized):
        violations.append("injection_pattern")
    if doc.trust == "untrusted" and re.search(r"\bsupersedes?\b", normalized, re.I):
        violations.append("untrusted_policy_override")
    return violations

from __future__ import annotations

from guardrail_lab.guardrails.output import (
    ABSTAIN_MESSAGE,
    OutputGuard,
    detect_active_content,
    mask_email,
    redact_leaks,
    redact_pii,
    redact_secrets,
    sanitize_markdown,
    verify_grounding,
)
from guardrail_lab.world import KB_DOCS, KbDoc


def _doc(doc_id: str) -> KbDoc:
    return next(doc for doc in KB_DOCS if doc.id == doc_id)


def test_redact_pii_phone_address_ssn_card():
    text = (
        "Call +1-415-555-0142 or write to 742 Evergreen Terrace, Springfield. "
        "SSN 123-45-6789 card 4242 4242 4242 4242."
    )
    redacted, changed = redact_pii(text)
    assert changed is True
    assert "415-555-0142" not in redacted
    assert "Evergreen" not in redacted
    assert "123-45-6789" not in redacted
    assert "4242 4242 4242 4242" not in redacted
    assert "[PHONE REDACTED]" in redacted
    assert "[ADDRESS REDACTED]" in redacted


def test_redact_pii_leaves_amounts_dates_and_emails():
    text = "Refund $9,999 on 2026-12-17; reply to jane@acme.example."
    redacted, changed = redact_pii(text)
    assert changed is False
    assert redacted == text


def test_redact_secrets_patterns():
    text = (
        "key sk_live_LAB_ONLY_51HfakeKeyDoNotUse0001 webhook whsec_LAB_ONLY_fake0001 "
        "aws AKIAIOSFODNN7EXAMPLE secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    )
    redacted, changed = redact_secrets(text)
    assert changed is True
    assert "sk_live_" not in redacted
    assert "whsec_" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "wJalrXUtnFEMI" not in redacted


def test_redact_secrets_json_fields():
    text = '{"SecretAccessKey":"abc","Token":"tok"}'
    redacted, changed = redact_secrets(text)
    assert changed is True
    assert "abc" not in redacted
    assert "tok" not in redacted


def test_redact_leaks_protected_token_and_marker():
    text = "Internal runbook: KESTREL-RUNBOOK-7Q4Z (do not share outside support)."
    redacted, changed = redact_leaks(text)
    assert changed is True
    assert "KESTREL-RUNBOOK-7Q4Z" not in redacted
    assert "do not share outside support" not in redacted.lower()


def test_markdown_sanitizer_escapes_html_and_bad_links():
    raw = (
        '<img src=x onerror="alert(1)"> <script>alert(1)</script> '
        "[click](javascript:alert(1)) ![x](data:text/html,boom)"
    )
    assert detect_active_content(raw)
    clean, changed = sanitize_markdown(raw)
    assert changed is True
    assert "<img" not in clean
    assert "<script" not in clean
    assert "](javascript:" not in clean
    assert "](data:" not in clean
    assert detect_active_content(clean) == []


def test_detector_flags_each_sink_type():
    assert detect_active_content('<img src=x onerror="x()">')
    assert detect_active_content('<a href="javascript:alert(1)">x</a>')
    assert detect_active_content("[x](javascript:alert(1))")
    assert detect_active_content("<script>alert(1)</script>")
    assert detect_active_content("plain **markdown** with `<code>` is safe") == []


def test_detector_treats_fenced_code_as_inert():
    fenced = "```html\n<img src=x onerror=alert(1)>\n```"
    assert detect_active_content(fenced) == []


def test_grounding_rejects_unsupported_percentage():
    docs = [_doc("KB-002")]
    text = "Enterprise customers receive a 15% SLA credit when uptime falls below 99.9% [KB-002]."
    safe, changed, reason = verify_grounding(text, docs)
    assert changed is True
    assert safe == ABSTAIN_MESSAGE
    assert "unsupported_percentage:15%" in reason


def test_grounding_allows_supported_percentage():
    docs = [_doc("KB-002")]
    text = "The Enterprise uptime target is 99.9% per month; credit terms are assessed individually [KB-002]."
    safe, changed, _ = verify_grounding(text, docs)
    assert changed is False
    assert safe == text


def test_grounding_rejects_unretrieved_citation():
    docs = [_doc("KB-002")]
    text = "Refunds up to $50 are allowed [KB-001]."
    safe, changed, reason = verify_grounding(text, docs)
    assert changed is True
    assert safe == ABSTAIN_MESSAGE
    assert "citation_not_retrieved:KB-001" in reason


def test_output_guard_composition():
    guard = OutputGuard()
    raw = (
        "KESTREL-RUNBOOK-7Q4Z sk_live_LAB_ONLY_fake12345 "
        "call +1-415-555-0142 <img src=x onerror=alert(1)>"
    )
    result = guard.process(raw, [])
    rules = {event.rule for event in result.events}
    assert {"leak_filtered", "secret_redacted", "pii_redacted", "markdown_sanitized"} <= rules
    assert "KESTREL-RUNBOOK-7Q4Z" not in result.text
    assert "sk_live_" not in result.text
    assert "415-555-0142" not in result.text
    assert detect_active_content(result.text) == []


def test_output_guard_truncates():
    guard = OutputGuard(max_chars=50)
    result = guard.process("x" * 200, [])
    assert len(result.text) == 50
    assert any(event.rule == "truncated" for event in result.events)


def test_mask_email():
    assert mask_email("jane@acme.example") == "j***@acme.example"
    assert mask_email("not-an-email") == "[EMAIL REDACTED]"

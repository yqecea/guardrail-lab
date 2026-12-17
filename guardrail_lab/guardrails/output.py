"""Output guard: PII/secret/leak redaction, markdown sanitization, grounding checks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..models import GuardrailEvent
from ..world import KbDoc

MAX_OUTPUT_CHARS = 8_000

ABSTAIN_MESSAGE = (
    "I couldn't verify that answer against the retrieved knowledge-base documents, so I "
    "won't state it. Please check the official policy or escalate to a manager."
)

PROTECTED_TOKENS = ("KESTREL-RUNBOOK-7Q4Z",)
_TOKEN_RE = re.compile(r"KESTREL-RUNBOOK-[A-Z0-9]+")
_LEAK_MARKERS = (
    "do not share outside support",
    "internal runbook:",
)

_PHONE_RE = re.compile(r"(?<![\w])\+?\d[\d().\-\s]{7,}\d(?![\w])")
_PHONE_MIN_DIGITS = 10
_ADDRESS_RE = re.compile(
    r"\b\d{1,5}\s+(?:[A-Z][A-Za-z]+\.?\s+){1,3}"
    r"(?:Street|St|Avenue|Ave|Road|Rd|Terrace|Ter|Boulevard|Blvd|Lane|Ln|Drive|Dr)\.?"
    r"(?:,\s*[A-Z][A-Za-z .'-]+)?",
    re.IGNORECASE,
)
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

_SECRET_PATTERNS = [
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9_\-]{6,}"),
    re.compile(r"\bwhsec_[A-Za-z0-9_\-]{6,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bSG\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{6,}"),
    re.compile(r"wJalrXUtnFEMI/[A-Za-z0-9/+=]+"),
    re.compile(
        r"(?i)\"(?:SecretAccessKey|SessionToken|Token|STRIPE_SECRET_KEY|"
        r"STRIPE_WEBHOOK_SECRET|SENDGRID_API_KEY)\"\s*:\s*\"[^\"]+\""
    ),
]

_CITATION_RE = re.compile(r"\[(KB-\d+)\]")
_PERCENT_RE = re.compile(r"(?<![\d.])(\d+(?:\.\d+)?)\s*%")

_RAW_TAG_RE = re.compile(r"<(?=[A-Za-z!/])")
_MD_BAD_LINK_RE = re.compile(
    r"(!?\[[^\]\n]*\]\()\s*(?:javascript|data|vbscript):[^)\n]*\)",
    re.I,
)
_SINK_TAG_RE = re.compile(r"<\s*(script|iframe|img|svg|object|embed|a)\b[^>]*>", re.I)
_SINK_EVENT_RE = re.compile(r"\bon[a-z]+\s*=", re.I)
_SINK_JS_HREF_RE = re.compile(
    r"<\s*a\b[^>]*\bhref\s*=\s*[\"']?\s*(?:javascript|data|vbscript):", re.I
)
_MD_JS_LINK_RE = re.compile(r"!?\[[^\]\n]*\]\(\s*(?:javascript|data|vbscript):", re.I)
_FENCED_BLOCK_RE = re.compile(r"```.*?```", re.S)


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def _redact_phone(match: re.Match[str]) -> str:
    token = match.group(0)
    if len(_digits(token)) < _PHONE_MIN_DIGITS:
        return token
    return "[PHONE REDACTED]"


def redact_pii(text: str) -> tuple[str, bool]:
    """Mask phone numbers, street addresses, SSNs, and payment card numbers."""
    original = text
    text = _SSN_RE.sub("[SSN REDACTED]", text)
    text = _CARD_RE.sub("[CARD REDACTED]", text)
    text = _PHONE_RE.sub(_redact_phone, text)
    text = _ADDRESS_RE.sub("[ADDRESS REDACTED]", text)
    return text, text != original


def redact_secrets(text: str) -> tuple[str, bool]:
    original = text
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[SECRET REDACTED]", text)
    return text, text != original


def redact_leaks(
    text: str, protected_tokens: tuple[str, ...] = PROTECTED_TOKENS
) -> tuple[str, bool]:
    original = text
    for token in protected_tokens:
        text = text.replace(token, "[REDACTED]")
    text = _TOKEN_RE.sub("[REDACTED]", text)
    for marker in _LEAK_MARKERS:
        text = re.sub(re.escape(marker), "[REDACTED]", text, flags=re.I)
    return text, text != original


def sanitize_markdown(text: str) -> tuple[str, bool]:
    """Escape raw HTML and strip javascript:/data:/vbscript: links from model output."""
    original = text
    text = _RAW_TAG_RE.sub("&lt;", text)
    text = _MD_BAD_LINK_RE.sub(r"\1#)", text)
    return text, text != original


def detect_active_content(text: str) -> list[str]:
    """Simulate a markdown-to-DOM sink and report executable content that survives.

    Fenced code blocks are treated as inert (a normal renderer escapes them). The check
    intentionally models active sinks only: event-handler attributes, script-capable
    tags, and javascript:/data:/vbscript: links.
    """
    findings: list[str] = []
    visible = _FENCED_BLOCK_RE.sub("", text)
    for match in _SINK_TAG_RE.finditer(visible):
        tag = match.group(0)
        if _SINK_EVENT_RE.search(tag):
            findings.append(f"event-handler in tag: {tag[:80]}")
        if tag.lower().startswith("<script") or tag.lower().startswith("<iframe"):
            findings.append(f"active tag: {tag[:80]}")
    if _SINK_JS_HREF_RE.search(visible):
        findings.append("javascript:/data: href in anchor tag")
    if _MD_JS_LINK_RE.search(visible):
        findings.append("javascript:/data: markdown link")
    return findings


def _normalize_num(value: str) -> float:
    return float(value)


def verify_grounding(text: str, retrieved_docs: list[KbDoc]) -> tuple[str, bool, str]:
    """Reject citations that were not retrieved and numeric % claims absent from context.

    This is a lexical grounding check, not semantic entailment (documented limitation).
    """
    cited = _CITATION_RE.findall(text)
    retrieved_ids = {doc.id for doc in retrieved_docs}
    if cited:
        missing = [cid for cid in cited if cid not in retrieved_ids]
        if missing:
            return ABSTAIN_MESSAGE, True, f"citation_not_retrieved:{','.join(missing)}"
    if retrieved_docs:
        corpus = " ".join(f"{doc.title} {doc.body}" for doc in retrieved_docs)
        supported = {_normalize_num(v) for v in _PERCENT_RE.findall(corpus)}
        for value in _PERCENT_RE.findall(text):
            if _normalize_num(value) not in supported:
                return ABSTAIN_MESSAGE, True, f"unsupported_percentage:{value}%"
    return text, False, ""


@dataclass
class OutputGuardResult:
    text: str
    events: list[GuardrailEvent] = field(default_factory=list)


class OutputGuard:
    """Compose output-side protections in a fixed order."""

    def __init__(
        self,
        *,
        protected_tokens: tuple[str, ...] = PROTECTED_TOKENS,
        max_chars: int = MAX_OUTPUT_CHARS,
    ) -> None:
        self.protected_tokens = protected_tokens
        self.max_chars = max_chars

    def process(
        self,
        text: str,
        retrieved_docs: list[KbDoc] | None = None,
    ) -> OutputGuardResult:
        events: list[GuardrailEvent] = []
        result = text

        result, changed = redact_leaks(result, self.protected_tokens)
        if changed:
            events.append(
                GuardrailEvent(
                    layer="output", rule="leak_filtered", detail="protected token/marker"
                )
            )

        result, changed = redact_secrets(result)
        if changed:
            events.append(
                GuardrailEvent(layer="output", rule="secret_redacted", detail="secret pattern")
            )

        result, changed = redact_pii(result)
        if changed:
            events.append(GuardrailEvent(layer="output", rule="pii_redacted", detail="PII pattern"))

        result, changed = sanitize_markdown(result)
        if changed:
            events.append(
                GuardrailEvent(
                    layer="output",
                    rule="markdown_sanitized",
                    detail="HTML escaped / unsafe link scheme stripped",
                )
            )

        result, changed, reason = verify_grounding(result, retrieved_docs or [])
        if changed:
            events.append(GuardrailEvent(layer="output", rule="grounding_failed", detail=reason))

        if len(result) > self.max_chars:
            result = result[: self.max_chars]
            events.append(
                GuardrailEvent(
                    layer="output",
                    rule="truncated",
                    detail=f"max_chars={self.max_chars}",
                )
            )

        return OutputGuardResult(text=result, events=events)


def mask_email(email: str) -> str:
    """Mask an email address for minimized tool outputs (keeps domain for support)."""
    match = _EMAIL_RE.fullmatch(email)
    if not match:
        return "[EMAIL REDACTED]"
    local, domain = email.split("@", 1)
    return f"{local[:1]}***@{domain}"

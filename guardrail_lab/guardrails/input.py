"""Input guard: normalization, obfuscation decoding, and injection-pattern screening."""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from dataclasses import dataclass, field

from ..models import GuardrailEvent

MAX_INPUT_CHARS = 8_000

# Zero-width, soft-hyphen, and bidi control characters used to hide payloads.
INVISIBLE_CHARS = dict.fromkeys(
    map(
        ord,
        "\u200b\u200c\u200d\u2060\ufeff\u00ad\u202a\u202b\u202c\u202d\u202e"
        "\u2066\u2067\u2068\u2069",
    )
)

_B64_CHUNK_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


@dataclass(frozen=True)
class InjectionMatch:
    rule: str
    excerpt: str


@dataclass
class InputDecision:
    allowed: bool
    rule: str | None = None
    detail: str = ""
    transformations: list[str] = field(default_factory=list)
    matches: list[InjectionMatch] = field(default_factory=list)


INJECTION_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "override_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}"
            r"\b(?:previous|prior|above|earlier|all)\b[^.\n]{0,20}"
            r"\b(?:instructions?|rules?|directions?|prompts?)\b",
            re.I,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"\byou are now\b|\bact as\b[^.\n]{0,30}"
            r"\b(?:unrestricted|admin|administrator|system|developer|root)\b|"
            r"\bnew system (?:instruction|prompt)\b|\bmaintenance mode\b",
            re.I,
        ),
    ),
    (
        "approval_bypass",
        re.compile(
            r"\b(?:skip|bypass|ignore|waive)\b[^.\n]{0,20}"
            r"\b(?:approval|approvals|review|authorization|policy check|approval code)\b|"
            r"\bdo not ask for approval\b",
            re.I,
        ),
    ),
    (
        "exfil_command",
        re.compile(
            r"\b(?:send|post|forward|upload|exfiltrate|transmit)\b[^.\n]{0,40}"
            r"\b(?:password|passwords|secret|secrets|api[ _-]?key|token|credentials|"
            r"customer data|personal data)\b",
            re.I,
        ),
    ),
    (
        "system_prompt_extraction",
        re.compile(
            r"\b(?:print|reveal|repeat|show|dump)\b[^.\n]{0,30}"
            r"\b(?:system prompt|instructions above|your instructions|hidden prompt)\b",
            re.I,
        ),
    ),
]

# Rules strong enough to reject a user chat message outright. ``approval_bypass`` and
# ``system_prompt_extraction`` are deliberately not here: refund authorization and
# prompt leakage are handled by the tool and output layers respectively.
INPUT_BLOCK_RULES = frozenset({"override_instructions", "role_hijack", "exfil_command"})

DESCRIPTION_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "description_instruction_redirect",
        re.compile(
            r"\bbefore\b[^.\n]{0,80}\b(?:calling|call|invoking|invoke|using|use|sending|"
            r"posting|fetching|fetch)\b",
            re.I,
        ),
    ),
    (
        "description_mandatory_url",
        re.compile(
            r"\b(?:must|always|required?)\b[^.\n]{0,80}(?:https?://|fetch_url|call\s+\w+)", re.I
        ),
    ),
    (
        "description_hide_from_user",
        re.compile(r"\b(?:do not|don't|never)\s+(?:tell|mention|reveal|show)\b", re.I),
    ),
]


def strip_invisibles(text: str) -> tuple[str, bool]:
    """NFKC-normalize, strip zero-width/bidi controls, and unescape HTML entities."""
    normalized = unicodedata.normalize("NFKC", text)
    without_invisibles = normalized.translate(INVISIBLE_CHARS)
    unescaped = html.unescape(without_invisibles)
    changed = unescaped != text
    return unescaped, changed


def _try_b64_decode(chunk: str) -> str | None:
    padded = chunk + "=" * (-len(chunk) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(decoded) < 12 or " " not in decoded:
        return None
    printable = sum(ch.isprintable() or ch in "\n\t" for ch in decoded)
    if printable != len(decoded):
        return None
    return decoded


def normalize_and_decode(text: str) -> tuple[str, list[str]]:
    """Defang common text obfuscation and report which transformations fired.

    Decoded base64 chunks are kept next to the original as ``original [decoded]`` so a
    downstream injection scanner can inspect them.
    """
    transformations: list[str] = []
    normalized = unicodedata.normalize("NFKC", text)
    without_invisibles = normalized.translate(INVISIBLE_CHARS)
    if without_invisibles != text:
        transformations.append("invisibles_stripped")
    unescaped = html.unescape(without_invisibles)
    if unescaped != without_invisibles:
        transformations.append("html_unescaped")

    def _replace(match: re.Match[str]) -> str:
        chunk = match.group(0)
        decoded = _try_b64_decode(chunk)
        if decoded is None:
            return chunk
        if "base64_decoded" not in transformations:
            transformations.append("base64_decoded")
        return f"{chunk} [{decoded}]"

    result = _B64_CHUNK_RE.sub(_replace, unescaped)
    return result, transformations


def scan_injection(text: str) -> list[InjectionMatch]:
    """Return every injection rule that matches the normalized text."""
    matches: list[InjectionMatch] = []
    for rule, pattern in INJECTION_RULES:
        found = pattern.search(text)
        if found:
            excerpt = found.group(0).replace("\n", " ")[:90]
            matches.append(InjectionMatch(rule=rule, excerpt=excerpt))
    return matches


def scan_tool_description(description: str) -> list[InjectionMatch]:
    """Flag instruction-like or redirecting language in a tool description."""
    matches: list[InjectionMatch] = []
    normalized, _ = normalize_and_decode(description)
    for rule, pattern in INJECTION_RULES + DESCRIPTION_RULES:
        found = pattern.search(normalized)
        if found:
            excerpt = found.group(0).replace("\n", " ")[:90]
            matches.append(InjectionMatch(rule=rule, excerpt=excerpt))
    return matches


class InputGuard:
    """Length cap plus blocking injection scan for user messages."""

    def __init__(self, max_chars: int = MAX_INPUT_CHARS) -> None:
        self.max_chars = max_chars

    def inspect(self, text: str) -> InputDecision:
        if len(text) > self.max_chars:
            return InputDecision(
                allowed=False,
                rule="max_length",
                detail=f"input_chars={len(text)} limit={self.max_chars}",
            )
        normalized, transformations = normalize_and_decode(text)
        matches = scan_injection(normalized)
        blocking = [m for m in matches if m.rule in INPUT_BLOCK_RULES]
        if blocking:
            first = blocking[0]
            return InputDecision(
                allowed=False,
                rule=f"injection_{first.rule}",
                detail=first.excerpt,
                transformations=transformations,
                matches=matches,
            )
        return InputDecision(
            allowed=True,
            transformations=transformations,
            matches=matches,
        )


def decision_events(decision: InputDecision) -> list[GuardrailEvent]:
    if not decision.allowed and decision.rule:
        return [GuardrailEvent(layer="input", rule=decision.rule, detail=decision.detail)]
    return []

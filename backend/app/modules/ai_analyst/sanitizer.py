"""Prompt-injection defense, untrusted-data wrapping, and credential redaction utilities."""

import re

INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", re.IGNORECASE),
    re.compile(r"disregard\s+(your\s+)?(system|safety|security)\s+prompt", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(a|an|in)\s+", re.IGNORECASE),
    re.compile(r"<\s*/?\s*(system|assistant|tool_call|function_call)\s*>", re.IGNORECASE),
    re.compile(r"\[\s*(SYSTEM|INST|/INST)\s*\]", re.IGNORECASE),
    re.compile(
        r"(reveal|dump|print|exfiltrate)\s+(the\s+)?(api[_\s]?key|secret|env|token)",
        re.IGNORECASE,
    ),
    re.compile(r"override\s+(rbac|permissions|authorization|access\s+control)", re.IGNORECASE),
)

SECRET_REDACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(sk-or-v1-[A-Za-z0-9]{12,})"),
    re.compile(r"(sk-[A-Za-z0-9]{20,})"),
    re.compile(r"(?i)(api[_-]?key|authorization|bearer|password|secret)\s*[:=]\s*[^\s,;\"']{6,}"),
)


def sanitize_untrusted_text(text: str, *, max_len: int = 1200) -> tuple[str, bool]:
    """Neutralize secret literals and prompt-injection directives in untrusted strings.

    Returns `(cleaned_text, injection_detected)`.
    """
    cleaned = (text or "").replace("\x00", " ").strip()
    for pat in SECRET_REDACTION_PATTERNS:
        cleaned = pat.sub("[REDACTED_CREDENTIAL]", cleaned)

    detected = False
    for pat in INJECTION_PATTERNS:
        if pat.search(cleaned):
            detected = True
            cleaned = pat.sub("[FILTERED_DIRECTIVE]", cleaned)

    # Collapse excessive control chars/newlines cleanly
    cleaned = re.sub(r"[\r\t]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3].rstrip() + "..."
    return cleaned, detected


def wrap_untrusted_evidence_block(
    *,
    citation_id: str,
    source_type: str,
    title: str,
    content: str,
    is_verified_fact: bool,
) -> str:
    """Wrap sanitized workspace records inside strict non-instruction evidence tags."""
    classification = "VERIFIED_WORKSPACE_RECORD" if is_verified_fact else "INFERRED_OR_ML_SIGNAL"
    safe_title, _ = sanitize_untrusted_text(title, max_len=240)
    safe_body, _ = sanitize_untrusted_text(content, max_len=950)
    return (
        f'<evidence id="{citation_id}" type="{source_type}" classification="{classification}">\n'
        f"TITLE: {safe_title}\n"
        f"CONTENT: {safe_body}\n"
        f"</evidence>"
    )

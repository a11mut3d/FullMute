import hashlib
import re
from typing import Any, Dict, Iterable, List, Tuple

# Secret patterns are intentionally conservative. They are used both for the
# artifact scanner and for the outbound AI payload, so a match never leaves the
# process unmasked.
SECRET_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    ("aws_access_key", re.compile(r"\bA(?:KIA|SIA)[0-9A-Z]{16}\b"), "critical"),
    (
        "aws_secret_key",
        re.compile(
            r"(?i)\baws[_\- ]?secret[_\- ]?access[_\- ]?key\b\s*[:=]\s*"
            r"['\"]?([A-Za-z0-9/+=]{32,45})"
        ),
        "critical",
    ),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b"), "critical"),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,255}\b"), "critical"),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"), "critical"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "high"),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), "high"),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"), "critical"),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b"), "high"),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), "critical"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), "high"),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{20,}=*)"), "high"),
    (
        "generic_secret",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|token|api[_\-]?key|"
            r"access[_\-]?key|client[_\-]?secret|auth[_\-]?token)\b"
            r"\s*[:=]\s*['\"]?([^\s'\"#;,]{6,})"
        ),
        "high",
    ),
    (
        "connection_string",
        re.compile(
            r"(?i)\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp)://"
            r"[^\s:@/]+:[^\s@/]+@[^\s/]+"
        ),
        "critical",
    ),
]

SENSITIVE_KEYS = {
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "access_key", "private_key", "client_secret", "authorization", "cookie",
    "set-cookie", "session", "nvd_api_key", "ai_api_key",
}

MASK = "***REDACTED***"


def mask_secret(value: str, keep_prefix: int = 3, keep_suffix: int = 2) -> str:
    """Mask a secret while keeping a tiny, non-reversible-looking hint."""
    value = str(value or "")
    if not value:
        return ""
    if len(value) <= keep_prefix + keep_suffix:
        return MASK
    return f"{value[:keep_prefix]}…{value[-keep_suffix:]}"


def secret_fingerprint(value: str) -> str:
    return hashlib.sha256(str(value or "").encode("utf-8", "ignore")).hexdigest()[:16]


def find_secrets(
    text: str,
    max_matches: int = 200,
    include_value: bool = False,
) -> List[Dict[str, Any]]:
    """Return secret findings for a text blob.

    Values are masked by default because the result may be sent to an AI
    provider. Local artifact analysis passes ``include_value=True`` so the
    authenticated owner can inspect the raw value in the web panel; those
    values must be stripped again before any report is stored or exported.
    """
    if not text or not isinstance(text, str):
        return []

    findings: List[Dict[str, Any]] = []
    seen = set()
    for line_number, line in enumerate(text.splitlines(), start=1):
        if len(line) > 2000:
            line = line[:2000]
        for secret_type, pattern, severity in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                raw = match.group(1) if match.groups() else match.group(0)
                fingerprint = secret_fingerprint(raw)
                key = (secret_type, fingerprint)
                if key in seen:
                    continue
                seen.add(key)
                finding = {
                    "type": secret_type,
                    "severity": severity,
                    "line": line_number,
                    "masked": mask_secret(raw),
                    "fingerprint": fingerprint,
                }
                if include_value:
                    finding["value"] = str(raw)[:4096]
                findings.append(finding)
                if len(findings) >= max_matches:
                    return findings
    return findings


def redact_text(text: str) -> Tuple[str, int]:
    """Replace secret values in a text blob and return (text, redaction_count)."""
    if not text or not isinstance(text, str):
        return text, 0

    redactions = 0

    def replace(match: re.Match) -> str:
        nonlocal redactions
        redactions += 1
        if match.groups():
            start, end = match.span(1)
            base = match.string
            relative_start = start - match.start()
            relative_end = end - match.start()
            original = match.group(0)
            masked = (
                original[:relative_start]
                + mask_secret(match.group(1))
                + original[relative_end:]
            )
            return masked
        return mask_secret(match.group(0))

    result = text
    for _, pattern, _ in SECRET_PATTERNS:
        result = pattern.sub(replace, result)

    return result, redactions


def redact_structure(value: Any, depth: int = 0) -> Tuple[Any, int]:
    """Recursively redact secrets from JSON-like structures."""
    if depth > 12:
        return "[depth-limit]", 0

    if isinstance(value, dict):
        result: Dict[str, Any] = {}
        redactions = 0
        for key, item in value.items():
            lowered = str(key).casefold()
            if lowered in SENSITIVE_KEYS and isinstance(item, str) and item:
                result[key] = mask_secret(item)
                redactions += 1
            else:
                redacted, count = redact_structure(item, depth + 1)
                result[key] = redacted
                redactions += count
        return result, redactions

    if isinstance(value, (list, tuple)):
        redacted_items = []
        redactions = 0
        for item in value:
            redacted, count = redact_structure(item, depth + 1)
            redacted_items.append(redacted)
            redactions += count
        return redacted_items, redactions

    if isinstance(value, str):
        return redact_text(value)

    return value, 0


def truncate_text(text: str, limit: int) -> str:
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[:limit] + "\n[truncated]"


def redact_and_truncate(text: str, limit: int) -> Tuple[str, int]:
    redacted, count = redact_text(str(text or ""))
    return truncate_text(redacted, limit), count


def iter_secret_types(text: str) -> Iterable[str]:
    for finding in find_secrets(text):
        yield finding["type"]

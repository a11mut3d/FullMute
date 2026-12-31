import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from fullmute.utils.logger import setup_logger

logger = setup_logger()

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"
DEFAULT_TIMEOUT = 60
DEFAULT_MAX_TOKENS = 4000
DEFAULT_MAX_REQUESTS = 5


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().casefold() in {"1", "true", "yes", "on", "y"}


def _as_int(value: Any, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, parsed))


def normalize_base_url(base_url: str) -> str:
    """Validate and normalise an OpenAI-compatible or Anthropic endpoint."""
    base_url = str(base_url or "").strip()
    if not base_url:
        return ""
    if any(char in base_url for char in "\r\n\t\\ "):
        raise ValueError("AI base URL contains invalid whitespace")
    if not base_url.startswith(("http://", "https://")):
        base_url = f"https://{base_url}"
    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("AI base URL must be an http(s) URL")
    hostname = parsed.hostname or ""
    if not hostname or not re.fullmatch(r"[A-Za-z0-9._:\-\[\]]+", hostname):
        raise ValueError("AI base URL has an invalid hostname")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError(f"AI base URL has an invalid port: {exc}") from exc
    if parsed.username or parsed.password:
        raise ValueError("AI base URL must not contain embedded credentials")
    return base_url.rstrip("/")


@dataclass
class AISettings:
    enabled: bool = False
    base_url: str = ""
    model: str = ""
    api_key: str = ""
    timeout: int = DEFAULT_TIMEOUT
    max_tokens: int = DEFAULT_MAX_TOKENS
    max_requests: int = DEFAULT_MAX_REQUESTS
    artifact_analysis: bool = True
    exploit_triage: bool = True
    auto_analyze: bool = False
    allow_additional_requests: bool = False
    cloudflare_assist: bool = False
    semgrep_enabled: bool = False
    provider: str = "openai"
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def configured(self) -> bool:
        if not self.base_url or not self.model:
            return False
        if self.api_key:
            return True
        # Local models (Ollama, LM Studio, vLLM) usually do not require a key.
        host = (urlparse(self.base_url).hostname or "").casefold()
        return host in {"localhost", "127.0.0.1", "::1", "host.docker.internal"}

    @property
    def usable(self) -> bool:
        return bool(self.enabled and self.configured)

    def public_dict(self) -> Dict[str, Any]:
        """Safe representation; never exposes the API key."""
        return {
            "enabled": self.enabled,
            "configured": self.configured,
            "usable": self.usable,
            "base_url": self.base_url,
            "model": self.model,
            "api_key_set": bool(self.api_key),
            "timeout": self.timeout,
            "max_tokens": self.max_tokens,
            "max_requests": self.max_requests,
            "artifact_analysis": self.artifact_analysis,
            "exploit_triage": self.exploit_triage,
            "auto_analyze": self.auto_analyze,
            "allow_additional_requests": self.allow_additional_requests,
            "cloudflare_assist": self.cloudflare_assist,
            "semgrep_enabled": self.semgrep_enabled,
            "provider": self.provider,
        }


def _detect_provider(base_url: str) -> str:
    lowered = str(base_url or "").casefold()
    if "anthropic" in lowered or lowered.rstrip("/").endswith("/messages"):
        return "anthropic"
    return "openai"


def load_ai_settings(
    user_settings: Optional[Dict[str, Any]] = None,
    config: Optional[Dict[str, Any]] = None,
    *,
    env: Optional[Dict[str, str]] = None,
) -> AISettings:
    """Build effective AI settings.

    Precedence: environment variables > user settings > application config.
    Environment variables are useful for CLI and for deployments that do not
    want to store the key in SQLite.
    """
    env = env if env is not None else os.environ
    app_config = (config or {}).get("ai", {}) or {}
    user = user_settings or {}

    def pick(*keys: str, default: Any = None) -> Any:
        for key in keys:
            value = user.get(key)
            if value not in (None, ""):
                return value
        for key in keys:
            value = app_config.get(key)
            if value not in (None, ""):
                return value
        return default

    base_url = (
        env.get("FULLMUTE_AI_BASE_URL")
        or pick("ai_base_url", "base_url", default=DEFAULT_BASE_URL)
    )
    model = (
        env.get("FULLMUTE_AI_MODEL")
        or pick("ai_model", "model", default=DEFAULT_MODEL)
    )
    api_key = (
        env.get("FULLMUTE_AI_API_KEY")
        or pick("ai_api_key", "api_key", default="")
    )

    try:
        base_url = normalize_base_url(base_url)
    except ValueError as exc:
        logger.warning("Invalid AI base URL: %s", exc)
        base_url = ""

    enabled = _as_bool(pick("ai_enabled", "enabled", default=False))
    return AISettings(
        enabled=enabled,
        base_url=base_url,
        model=str(model or "").strip(),
        api_key=str(api_key or "").strip(),
        timeout=_as_int(pick("ai_timeout", "timeout", default=DEFAULT_TIMEOUT), DEFAULT_TIMEOUT, 5, 600),
        max_tokens=_as_int(
            pick("ai_max_tokens", "max_tokens", default=DEFAULT_MAX_TOKENS),
            DEFAULT_MAX_TOKENS,
            256,
            32000,
        ),
        max_requests=_as_int(
            pick("ai_max_requests", "max_requests", default=DEFAULT_MAX_REQUESTS),
            DEFAULT_MAX_REQUESTS,
            1,
            20,
        ),
        artifact_analysis=_as_bool(
            pick("ai_artifact_analysis", "artifact_analysis", default=True), True
        ),
        exploit_triage=_as_bool(
            pick("ai_exploit_triage", "exploit_triage", default=True), True
        ),
        auto_analyze=_as_bool(
            pick("ai_auto_analyze", "auto_analyze", default=False)
        ),
        allow_additional_requests=_as_bool(
            pick("ai_allow_additional_requests", "allow_additional_requests", default=False)
        ),
        cloudflare_assist=_as_bool(
            pick("ai_cloudflare_assist", "cloudflare_assist", default=False)
        ),
        semgrep_enabled=_as_bool(
            pick("ai_semgrep_enabled", "semgrep_enabled", default=False)
        ),
        provider=_detect_provider(base_url),
    )

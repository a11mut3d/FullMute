import asyncio
import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional

import aiohttp

from fullmute.ai.config import AISettings
from fullmute.ai.prompts import extract_json_object
from fullmute.utils.logger import setup_logger

logger = setup_logger()

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
RETRYABLE_STATUSES = {408, 409, 425, 429, 500, 502, 503, 504}


class AIClientError(Exception):
    """Raised when the configured AI provider cannot produce a response."""


@dataclass
class AIResult:
    text: str
    model: str
    duration: float
    usage: Dict[str, Any] = field(default_factory=dict)


class AIClient:
    def __init__(
        self,
        settings: AISettings,
        audit: Optional[Callable[..., None]] = None,
        session: Optional[aiohttp.ClientSession] = None,
    ):
        self.settings = settings
        self.audit = audit
        self._session = session
        self._owns_session = session is None

    async def __aenter__(self) -> "AIClient":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    async def close(self) -> None:
        if self._owns_session and self._session and not self._session.closed:
            await self._session.close()
        self._session = None

    @property
    def endpoint(self) -> str:
        base = self.settings.base_url.rstrip("/")
        if self.settings.provider == "anthropic":
            if base.endswith("/messages"):
                return base
            if base.endswith("/v1"):
                return f"{base}/messages"
            return f"{base}/v1/messages"
        if base.endswith("/chat/completions"):
            return base
        if base.endswith("/v1") or "/v1/" in base:
            return f"{base}/chat/completions"
        return f"{base}/v1/chat/completions"

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.settings.provider == "anthropic":
            if self.settings.api_key:
                headers["x-api-key"] = self.settings.api_key
            headers["anthropic-version"] = "2023-06-01"
        else:
            if self.settings.api_key:
                headers["Authorization"] = f"Bearer {self.settings.api_key}"
            if "openrouter.ai" in self.settings.base_url:
                headers.setdefault("HTTP-Referer", "https://github.com/fullmute")
                headers.setdefault("X-Title", "FullMute")
        return headers

    def _payload(self, system: str, user: str, max_tokens: int) -> Dict[str, Any]:
        if self.settings.provider == "anthropic":
            return {
                "model": self.settings.model,
                "max_tokens": max_tokens,
                "temperature": 0.1,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            }
        return {
            "model": self.settings.model,
            "temperature": 0.1,
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }

    def _parse_response(self, payload: Dict[str, Any]) -> str:
        if self.settings.provider == "anthropic":
            blocks = payload.get("content")
            if isinstance(blocks, list):
                texts = [
                    str(block.get("text") or "")
                    for block in blocks
                    if isinstance(block, dict) and block.get("type") == "text"
                ]
                return "\n".join(text for text in texts if text)
            raise AIClientError("AI provider returned an unexpected response shape")

        choices = payload.get("choices")
        if not isinstance(choices, list) or not choices:
            raise AIClientError("AI provider returned no choices")
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        if not isinstance(message, dict):
            raise AIClientError("AI provider returned an empty message")
        content = message.get("content")
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            texts = [
                str(part.get("text") or "")
                for part in content
                if isinstance(part, dict) and part.get("type") in (None, "text")
            ]
            return "\n".join(text for text in texts if text)
        raise AIClientError("AI provider returned unsupported message content")

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=self.settings.timeout)
            connector = aiohttp.TCPConnector(ssl=True, limit=4)
            self._session = aiohttp.ClientSession(timeout=timeout, connector=connector)
            self._owns_session = True
        return self._session

    async def complete(
        self,
        system: str,
        user: str,
        *,
        max_tokens: Optional[int] = None,
        action: str = "completion",
    ) -> AIResult:
        if not self.settings.configured:
            raise AIClientError("AI provider is not configured")

        session = await self._get_session()
        tokens = max(256, min(
            int(max_tokens or self.settings.max_tokens),
            32000,
        ))
        started = time.monotonic()
        last_error = "unknown error"

        for attempt in range(2):
            try:
                async with session.post(
                    self.endpoint,
                    headers=self._headers(),
                    json=self._payload(system, user, tokens),
                ) as response:
                    raw = await response.content.read(MAX_RESPONSE_BYTES + 1)
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise AIClientError("AI response exceeded the size limit")
                    if response.status >= 400:
                        detail = raw[:400].decode("utf-8", "replace")
                        last_error = f"HTTP {response.status}"
                        if response.status in RETRYABLE_STATUSES and attempt == 0:
                            await asyncio.sleep(1.5)
                            continue
                        # Never include request headers or the key in the log.
                        logger.warning(
                            "AI request failed (%s) with HTTP %s: %s",
                            action, response.status, detail[:200],
                        )
                        raise AIClientError(f"AI provider error: HTTP {response.status}")
                    try:
                        payload = json.loads(raw)
                    except ValueError as exc:
                        raise AIClientError("AI provider returned invalid JSON") from exc
                    text = self._parse_response(payload)
                    usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
                    duration = time.monotonic() - started
                    self._record_audit(
                        action=action,
                        status="ok",
                        prompt_chars=len(system) + len(user),
                        response_chars=len(text),
                    )
                    return AIResult(
                        text=text,
                        model=self.settings.model,
                        duration=duration,
                        usage=usage,
                    )
            except asyncio.TimeoutError:
                last_error = "timeout"
                if attempt == 0:
                    await asyncio.sleep(1.0)
                    continue
            except aiohttp.ClientError as exc:
                last_error = exc.__class__.__name__
                if attempt == 0:
                    await asyncio.sleep(1.0)
                    continue

        self._record_audit(
            action=action,
            status="error",
            prompt_chars=len(system) + len(user),
            response_chars=0,
            error=last_error,
        )
        raise AIClientError(f"AI request failed: {last_error}")

    async def complete_json(
        self,
        system: str,
        user: str,
        *,
        action: str = "json",
        max_tokens: Optional[int] = None,
    ) -> Dict[str, Any]:
        result = await self.complete(system, user, max_tokens=max_tokens, action=action)
        try:
            return extract_json_object(result.text)
        except ValueError:
            repair_user = (
                f"{user}\n\nYour previous answer was not valid JSON. "
                "Return only the JSON object described in the task."
            )
            repaired = await self.complete(
                system,
                repair_user,
                max_tokens=max_tokens,
                action=f"{action}-repair",
            )
            try:
                return extract_json_object(repaired.text)
            except ValueError as exc:
                raise AIClientError("AI returned malformed JSON twice") from exc

    def _record_audit(self, **fields: Any) -> None:
        if not callable(self.audit):
            return
        try:
            self.audit(**fields)
        except Exception:
            logger.debug("AI audit callback failed", exc_info=True)

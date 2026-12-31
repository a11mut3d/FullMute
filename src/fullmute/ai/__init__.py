"""Optional AI-assisted analysis for FullMute.

The AI layer is deliberately read-only: it never executes exploits and never
receives raw secrets. Every model response is treated as untrusted data and
validated before it reaches the stored report.
"""

from fullmute.ai.config import AISettings, load_ai_settings
from fullmute.ai.client import AIClient, AIClientError

__all__ = [
    "AISettings",
    "load_ai_settings",
    "AIClient",
    "AIClientError",
]

import asyncio
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from fullmute.ai.config import AISettings
from fullmute.ai.prompts import json_contract, system_prompt, wrap_untrusted
from fullmute.ai.redaction import redact_text, truncate_text
from fullmute.analysis.cloudflare import fetch_with_challenge_handling
from fullmute.utils.logger import setup_logger

logger = setup_logger()

MAX_PROBE_BYTES = 256 * 1024

CMS_PROBES: Dict[str, List[str]] = {
    "wordpress": [
        "/wp-json/",
        "/wp-login.php",
        "/readme.html",
        "/xmlrpc.php",
    ],
    "joomla": [
        "/administrator/manifests/files/joomla.xml",
        "/language/en-GB/en-GB.xml",
        "/README.txt",
    ],
    "drupal": [
        "/CHANGELOG.txt",
        "/core/CHANGELOG.txt",
        "/core/lib/Drupal.php",
    ],
    "bitrix": [
        "/bitrix/modules/main/classes/general/version.php",
        "/bitrix/admin/",
    ],
    "typo3": [
        "/typo3/sysext/core/Documentation/Changelog/",
        "/typo3conf/LocalConfiguration.php",
    ],
    "laravel": [
        "/storage/logs/laravel.log",
        "/health",
    ],
    "django": [
        "/admin/login/",
    ],
    "express": [
        "/package.json",
        "/health",
    ],
    "nginx": ["/nginx_status"],
    "apache": ["/server-status"],
}

GENERIC_PROBES = ["/robots.txt", "/sitemap.xml"]

VERSION_SIGNATURES: List[Tuple[str, re.Pattern]] = [
    ("WordPress", re.compile(r"wp-(?:includes|content)/(?:js|themes)/[^\"']*?[?&]ver=([0-9][0-9A-Za-z.\-]+)")),
    ("WordPress", re.compile(r"(?i)<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']WordPress\s*([0-9.]+)")),
    ("Joomla", re.compile(r"(?i)Joomla!\s*([0-9]+\.[0-9.]+)")),
    ("Drupal", re.compile(r"(?i)Drupal\s+([0-9]+\.[0-9.]+)")),
    ("Bitrix", re.compile(r"(?i)Bitrix\s*([0-9.]+)")),
    ("PHP", re.compile(r"(?i)\bPHP/([0-9]+\.[0-9.]+)")),
    ("nginx", re.compile(r"(?i)\bnginx/([0-9]+\.[0-9.]+)")),
    ("Apache", re.compile(r"(?i)\bApache/([0-9]+\.[0-9.]+)")),
    ("Express", re.compile(r"(?i)X-Powered-By:\s*Express")),
    ("ASP.NET", re.compile(r"(?i)X-AspNet-Version:\s*([0-9.]+)")),
    ("Laravel", re.compile(r"(?i)Laravel\s*([0-9.]+)")),
    ("Django", re.compile(r"(?i)csrfmiddlewaretoken|__admin_media_prefix__")),
    ("Spring", re.compile(r"(?i)Whitelabel Error Page|X-Application-Context")),
]

META_GENERATOR = re.compile(
    r"(?is)<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']{1,200})[\"']"
)


def _public_technologies(value: Any) -> Any:
    """Return technology data without internal underscore metadata."""
    if isinstance(value, dict):
        return {
            key: _public_technologies(item)
            for key, item in value.items()
            if not str(key).startswith("_")
        }
    if isinstance(value, list):
        return [_public_technologies(item) for item in value]
    return value


def _technology_names(technologies: Any) -> List[str]:
    names: List[str] = []
    if isinstance(technologies, dict):
        for key, items in technologies.items():
            if str(key).startswith('_'):
                continue
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        names.append(str(item.get("name") or ""))
                    else:
                        names.append(str(item))
            elif isinstance(items, dict):
                names.extend(str(item_name) for item_name in items)
    elif isinstance(technologies, list):
        for item in technologies:
            if isinstance(item, dict):
                names.append(str(item.get("name") or ""))
            else:
                names.append(str(item))
    return [name.casefold() for name in names if name]


def deterministic_probes(technologies: Any, limit: int) -> List[str]:
    names = _technology_names(technologies)
    selected: List[str] = []
    for technology, probes in CMS_PROBES.items():
        if any(technology in name for name in names):
            for probe in probes:
                if probe not in selected:
                    selected.append(probe)
    for probe in GENERIC_PROBES:
        if probe not in selected:
            selected.append(probe)
    return selected[:max(1, limit)]


def validate_probe_path(path: str) -> Optional[str]:
    path = str(path or "").strip()
    if not path:
        return None
    if path.startswith(("http://", "https://", "//")):
        return None
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 300 or any(char in path for char in ("\r", "\n", "\x00", "\\")):
        return None
    if ".." in path:
        return None
    parsed = urlparse(path)
    if parsed.scheme or parsed.netloc:
        return None
    if parsed.fragment:
        path = path.split("#", 1)[0]
    return path


async def ai_suggest_requests(
    ai_client: Any,
    domain: str,
    technologies: Any,
    limit: int,
) -> Dict[str, Any]:
    if ai_client is None or limit <= 0:
        return {"paths": [], "notes": []}
    contract = json_contract(
        '{"requests":[{"path":"/example","reason":"why this fingerprint check helps"}],'
        '"notes":["short"]}'
    )
    user = (
        "Suggest up to {limit} same-origin GET requests that would clarify an "
        "uncertain CMS/framework fingerprint. Only relative paths beginning with '/'. "
        "Never suggest POST, authentication, fuzzing, file upload, shell commands, "
        "or requests to other hosts. Prefer public metadata files. "
        f"{contract}\n"
        + wrap_untrusted("target fingerprint context", {
            "domain": domain,
            "technologies": _public_technologies(technologies),
        }, limit=4000)
    ).replace("{limit}", str(limit))
    try:
        payload = await ai_client.complete_json(
            system_prompt("Suggest safe, read-only fingerprint probes for a web target."),
            user,
            action="investigation-plan",
        )
    except Exception as exc:
        logger.warning("AI investigation planning failed: %s", exc)
        return {"paths": [], "notes": [f"AI planning failed: {str(exc)[:120]}"]}

    paths: List[str] = []
    for item in payload.get("requests", [])[:limit]:
        if isinstance(item, dict):
            clean = validate_probe_path(item.get("path"))
            if clean and clean not in paths:
                paths.append(clean)
    return {"paths": paths, "notes": payload.get("notes", [])[:10]}


def extract_signals(
    path: str,
    status: int,
    headers: Dict[str, str],
    content: str,
) -> Dict[str, Any]:
    headers = {str(k): str(v) for k, v in (headers or {}).items()}
    searchable = "\n".join([
        f"{key}: {value}" for key, value in headers.items()
    ]) + "\n" + content
    signals: List[Dict[str, str]] = []
    seen = set()

    for technology, pattern in VERSION_SIGNATURES:
        match = pattern.search(searchable)
        if not match:
            continue
        version = match.group(1) if match.groups() else ""
        key = (technology, version)
        if key in seen:
            continue
        seen.add(key)
        signals.append({
            "technology": technology,
            "version": version[:40],
            "source": path,
        })
        if len(signals) >= 20:
            break

    generator = META_GENERATOR.search(content or "")
    generator_value = ""
    if generator:
        generator_value, _ = redact_text(re.sub(r"\s+", " ", generator.group(1)).strip()[:200])

    endpoints = []
    if status == 200 and content:
        for match in re.finditer(r"(?i)(?:href|src|action)=[\"']([^\"'#]{1,200})[\"']", content):
            candidate = match.group(1)
            if candidate.startswith(("/", "./", "../")) and candidate not in endpoints:
                endpoints.append(candidate[:200])
            if len(endpoints) >= 15:
                break

    interesting_headers = {
        key: value[:200]
        for key, value in headers.items()
        if key.casefold() in {
            "server", "x-powered-by", "x-generator", "x-aspnet-version",
            "x-drupal-cache", "x-drupal-dynamic-cache", "x-application-context",
            "via", "cf-ray", "x-cache",
        }
    }
    return {
        "signals": signals,
        "generator": generator_value,
        "headers": interesting_headers,
        "endpoints": endpoints,
    }


async def run_investigation(
    domain: str,
    technologies: Any,
    settings: AISettings,
    ai_client: Any = None,
    *,
    extra_paths: Optional[List[str]] = None,
) -> Dict[str, Any]:
    if not settings.allow_additional_requests:
        return {"enabled": False, "requests": [], "signals": [], "notes": []}

    technologies = _public_technologies(technologies)
    limit = max(1, min(int(settings.max_requests), 20))
    paths = deterministic_probes(technologies, limit)
    for path in extra_paths or []:
        clean = validate_probe_path(path)
        if clean and clean not in paths:
            paths.append(clean)

    ai_notes: List[str] = []
    if ai_client is not None and len(paths) < limit:
        plan = await ai_suggest_requests(ai_client, domain, technologies, limit - len(paths))
        paths.extend(plan.get("paths", []))
        ai_notes.extend(str(note)[:300] for note in plan.get("notes", []))
    paths = paths[:limit]

    origin = domain if domain.startswith(("http://", "https://")) else f"https://{domain}"
    parsed = urlparse(origin)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    requests: List[Dict[str, Any]] = []
    all_signals: List[Dict[str, str]] = []
    endpoints: List[str] = []

    async def probe(path: str) -> None:
        url = origin + path
        result = await fetch_with_challenge_handling(
            url,
            timeout=min(20, max(8, settings.timeout // 3)),
            allow_playwright=True,
            ai_client=ai_client,
            ai_assist=bool(settings.cloudflare_assist and ai_client is not None),
        )
        content = result.get("html") or ""
        redacted, redactions = redact_text(content[:MAX_PROBE_BYTES])
        extracted = extract_signals(path, int(result.get("status") or 0), result.get("headers") or {}, redacted)
        all_signals.extend(extracted["signals"])
        endpoints.extend(extracted["endpoints"])
        requests.append({
            "path": path,
            "status": result.get("status"),
            "final_url": result.get("final_url"),
            "challenge": (result.get("challenge") or {}).get("provider"),
            "used_browser": result.get("used_browser", False),
            "ai_assisted": result.get("ai_assisted", False),
            "error": result.get("error", ""),
            "bytes": len(content),
            "redactions": redactions,
            "generator": extracted["generator"],
            "headers": extracted["headers"],
            "signals": extracted["signals"],
            "endpoints": extracted["endpoints"][:10],
        })

    semaphore = asyncio.Semaphore(2)

    async def bounded(path: str) -> None:
        async with semaphore:
            try:
                await probe(path)
            except Exception as exc:
                logger.debug("Investigation probe failed for %s: %s", path, exc)

    await asyncio.gather(*(bounded(path) for path in paths))

    unique_signals = []
    seen = set()
    for signal in all_signals:
        key = (signal.get("technology"), signal.get("version"))
        if key in seen:
            continue
        seen.add(key)
        unique_signals.append(signal)

    return {
        "enabled": True,
        "requests": requests,
        "signals": unique_signals[:30],
        "endpoints": list(dict.fromkeys(endpoints))[:30],
        "notes": ai_notes,
    }


async def ai_refine_investigation(
    ai_client: Any,
    domain: str,
    investigation: Dict[str, Any],
) -> Dict[str, Any]:
    if ai_client is None:
        return {}
    contract = json_contract(
        '{"technologies":[{"name":"WordPress","version":"6.4.2","confidence":0.8,'
        '"evidence":"path or header"}],"notes":["short"],"uncertain":true}'
    )
    user = (
        "Using only the collected read-only HTTP evidence, refine the technology "
        "fingerprint. Do not invent versions without a matching evidence string. "
        "If evidence is insufficient, leave version empty and lower confidence. "
        f"{contract}\n"
        + wrap_untrusted("investigation evidence", {
            "domain": domain,
            "investigation": investigation,
        }, limit=8000)
    )
    try:
        payload = await ai_client.complete_json(
            system_prompt("Refine a CMS/framework fingerprint from read-only HTTP evidence."),
            user,
            action="fingerprint-refine",
        )
    except Exception as exc:
        logger.warning("AI fingerprint refinement failed: %s", exc)
        return {}

    technologies = []
    for item in payload.get("technologies", [])[:15]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()[:100]
        if not name:
            continue
        try:
            confidence = max(0.0, min(1.0, float(item.get("confidence") or 0)))
        except (TypeError, ValueError):
            confidence = 0.0
        technologies.append({
            "name": name,
            "version": str(item.get("version") or "").strip()[:40],
            "confidence": confidence,
            "evidence": truncate_text(str(item.get("evidence") or "")[:300], 300),
        })
    return {
        "technologies": technologies,
        "notes": [str(note)[:300] for note in payload.get("notes", [])[:10]],
        "uncertain": bool(payload.get("uncertain", False)),
    }

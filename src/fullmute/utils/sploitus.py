import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

from fullmute.utils.logger import setup_logger

logger = setup_logger()


# Sploitus' public web search endpoint is a keyless POST /search. The newer
# /api/v1 partner API requires a bearer token, so it cannot be used by default.
SPLOITUS_SEARCH_URL = "https://sploitus.com/search"
CVE_PATTERN = re.compile(r'^CVE-\d{4}-\d{4,}$')
CVE_TOKEN_PATTERN = re.compile(r'CVE-\d{4}-\d{4,}')
DEFAULT_TIMEOUT = 20.0
DEFAULT_MAX_RESULTS = 30
MIN_REQUEST_INTERVAL = 0.5

_throttle_lock = threading.Lock()
_last_request_at = 0.0

_cooldown_lock = threading.Lock()
_cooldown_until = 0.0


def _set_cooldown(seconds: float) -> None:
    global _cooldown_until

    with _cooldown_lock:
        _cooldown_until = max(_cooldown_until, time.monotonic() + seconds)


def _in_cooldown() -> bool:
    with _cooldown_lock:
        return time.monotonic() < _cooldown_until


def _throttle() -> None:
    """Keep Sploitus requests spaced out across worker threads."""
    global _last_request_at

    with _throttle_lock:
        now = time.monotonic()
        wait_time = _last_request_at + MIN_REQUEST_INTERVAL - now
        if wait_time > 0:
            time.sleep(wait_time)
        _last_request_at = time.monotonic()


def _build_headers(cve_id: str) -> Dict[str, str]:
    return {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
        ),
        "Origin": "https://sploitus.com",
        "Referer": f"https://sploitus.com/?query={urllib.parse.quote(cve_id)}",
    }


def _request_once(cve_id: str, timeout: float) -> Optional[Dict]:
    if _in_cooldown():
        logger.debug("Sploitus temporarily disabled after a previous error")
        return None

    body = json.dumps({
        "type": "exploits",
        "sort": "default",
        "query": cve_id,
        "title": False,
        "offset": 0,
    }).encode("utf-8")
    request = urllib.request.Request(
        SPLOITUS_SEARCH_URL,
        data=body,
        headers=_build_headers(cve_id),
        method="POST",
    )

    _throttle()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(5 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            retry_after = exc.headers.get("Retry-After") if exc.headers else None
            try:
                wait_time = float(retry_after) if retry_after else 5.0
            except (TypeError, ValueError):
                wait_time = 5.0
            logger.warning(
                "Sploitus rate limited (HTTP 429); retrying in %.1fs", wait_time
            )
            time.sleep(min(wait_time, 15.0))
            request = urllib.request.Request(
                SPLOITUS_SEARCH_URL,
                data=body,
                headers=_build_headers(cve_id),
                method="POST",
            )
            _throttle()
            try:
                with urllib.request.urlopen(request, timeout=timeout) as response:
                    raw = response.read(5 * 1024 * 1024)
            except Exception as retry_exc:
                logger.warning(
                    "Sploitus request failed for %s after retry: %s",
                    cve_id,
                    retry_exc,
                )
                _set_cooldown(60.0)
                return None
        else:
            logger.warning(
                "Sploitus request failed for %s with HTTP %s",
                cve_id,
                exc.code,
            )
            if exc.code in (403, 503):
                # Cloudflare challenge or upstream outage: stop hammering it
                # for the rest of this scan.
                _set_cooldown(300.0)
            return None
    except Exception as exc:
        logger.warning("Sploitus request failed for %s: %s", cve_id, exc)
        return None

    try:
        payload = json.loads(raw)
    except (TypeError, ValueError) as exc:
        logger.warning("Sploitus returned invalid JSON for %s: %s", cve_id, exc)
        _set_cooldown(300.0)
        return None
    return payload if isinstance(payload, dict) else None


def _extract_exploit_id(href: str, item_type: str) -> Optional[str]:
    if item_type == "exploitdb" or "exploit-db.com/exploits/" in href:
        match = re.search(r"/exploits/(\d+)", href)
        if match:
            return match.group(1)
    return None


def _extract_cve_tokens(value) -> set:
    tokens = set()
    if value is None:
        return tokens
    values = value if isinstance(value, (list, tuple, set)) else [value]
    for entry in values:
        if entry is None:
            continue
        text = str(entry).upper()
        found = CVE_TOKEN_PATTERN.findall(text)
        if found:
            tokens.update(found)
        else:
            stripped = text.strip()
            if stripped:
                tokens.add(stripped)
    return tokens


def _mentions_cve(item: Dict, cve_id: str) -> bool:
    listed_raw = item.get("cve_list")
    listed = _extract_cve_tokens(listed_raw)
    if listed:
        return cve_id.upper() in listed
    cve_string = str(item.get("cve_string") or "")
    if cve_string.strip():
        tokens = _extract_cve_tokens(cve_string)
        return cve_id.upper() in tokens
    return True


def _build_exploit(cve_id: str, item: Dict) -> Optional[Dict]:
    href = str(item.get("href") or "").strip()
    if href and not href.casefold().startswith(("http://", "https://")):
        href = ""
    exploit_id = ""
    item_type = str(item.get("type") or "unknown").strip().lower()
    if href:
        exploit_id = _extract_exploit_id(href, item_type) or ""
    if not href:
        identifier = str(item.get("id") or "").strip()
        if not identifier:
            return None
        href = (
            "https://sploitus.com/exploit?id="
            f"{urllib.parse.quote(identifier)}"
        )

    title = str(item.get("title") or "").strip()
    if not title:
        title = str(item.get("id") or href).strip()

    description = str(item.get("description") or "").strip()
    source_type = item_type or "unknown"
    return {
        "cve_id": cve_id,
        "title": title[:300],
        "path": href,
        "url": href,
        "source": "sploitus",
        "source_type": source_type,
        "type": source_type,
        "exploit_id": exploit_id or None,
        "edb_url": (
            href
            if exploit_id and "exploit-db.com" in href
            else None
        ),
        "published": item.get("published"),
        "language": item.get("language"),
        "score": item.get("score"),
        "epss_score": item.get("epss_score"),
        "description": description[:500],
    }


def search_sploitus_with_status(
    cve_id: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_results: int = DEFAULT_MAX_RESULTS,
) -> Tuple[List[Dict], bool]:
    """Search Sploitus for a CVE.

    Returns the exploit list and whether the request itself succeeded. The
    second value lets the caller avoid caching an empty result when Sploitus
    was simply unreachable.
    """
    cve_id = (cve_id or "").strip().upper()
    if not CVE_PATTERN.match(cve_id):
        logger.warning("Invalid CVE ID format for Sploitus: %s", cve_id)
        return [], False

    payload = _request_once(cve_id, max(5.0, float(timeout)))
    if payload is None:
        return [], False

    entries = payload.get("exploits")
    if not isinstance(entries, list):
        return [], True

    exploits = []
    seen = set()
    for item in entries:
        if not isinstance(item, dict):
            continue
        if not _mentions_cve(item, cve_id):
            continue
        exploit = _build_exploit(cve_id, item)
        if not exploit:
            continue
        key = exploit["url"].rstrip("/").casefold()
        if key in seen:
            continue
        seen.add(key)
        exploits.append(exploit)
        if len(exploits) >= max(1, int(max_results)):
            break

    if exploits:
        logger.info("Sploitus returned %s exploits for %s", len(exploits), cve_id)
    else:
        logger.debug("Sploitus returned no exploits for %s", cve_id)
    return exploits, True


def search_sploitus(
    cve_id: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_results: int = DEFAULT_MAX_RESULTS,
) -> List[Dict]:
    exploits, _ = search_sploitus_with_status(cve_id, timeout, max_results)
    return exploits

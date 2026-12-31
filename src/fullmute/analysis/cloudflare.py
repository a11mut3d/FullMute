import asyncio
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin

import aiohttp

from fullmute.ai.prompts import system_prompt, wrap_untrusted, json_contract
from fullmute.utils.cloudflare_bypass import CloudflareBypass
from fullmute.utils.http_client import check_url_safety
from fullmute.utils.logger import setup_logger

logger = setup_logger()

MAX_HTML_BYTES = 1024 * 1024

CF_INDICATORS = (
    "checking your browser",
    "just a moment",
    "cf-browser-verification",
    "cf-challenge",
    "challenge-platform",
    "ray id:",
    "attention required! | cloudflare",
    "enable javascript and cookies to continue",
    "you are being redirected",
)

JS_COOKIE_PATTERN = re.compile(
    r"document\.cookie\s*=\s*['\"]([^='\";\s]+)=([^'\";\s]+)['\"]",
    re.I,
)

SAFE_HEADER_NAMES = {
    "user-agent",
    "accept",
    "accept-language",
    "referer",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "cache-control",
}

PROTECTED_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
}


def classify_challenge(status: int, html: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    lowered = (html or "").casefold()
    indicators = [item for item in CF_INDICATORS if item in lowered]
    headers = {str(k).casefold(): str(v) for k, v in (headers or {}).items()}
    server = headers.get("server", "").casefold()
    is_cloudflare = bool(indicators) or "cloudflare" in server
    ray_id = headers.get("cf-ray")
    js_cookie = bool(JS_COOKIE_PATTERN.search(html or "")) or (
        "document.cookie" in lowered and "location.reload" in lowered
    )
    title_match = re.search(r"(?is)<title[^>]*>(.*?)</title>", html or "")
    title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:200] if title_match else ""

    if status not in (403, 429, 503) and not is_cloudflare and not js_cookie:
        return {"is_challenge": False, "provider": None, "indicators": [], "title": title}

    provider = "cloudflare" if is_cloudflare else ("js_cookie" if js_cookie else "waf")
    return {
        "is_challenge": True,
        "provider": provider,
        "indicators": indicators[:8],
        "title": title,
        "ray_id": ray_id,
        "js_cookie": js_cookie,
        "status": status,
        "server": server,
    }


async def _direct_get(
    url: str,
    *,
    timeout: int,
    headers: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    request_headers = {
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Cache-Control": "no-cache",
    }
    if headers:
        for key, value in headers.items():
            if str(key).casefold() in PROTECTED_HEADERS:
                continue
            request_headers[str(key)] = str(value)[:300]

    client_timeout = aiohttp.ClientTimeout(total=max(5, int(timeout)))
    try:
        async with aiohttp.ClientSession(timeout=client_timeout) as session:
            async with session.get(
                url,
                headers=request_headers,
                cookies=cookies or None,
                ssl=False,
                allow_redirects=True,
            ) as response:
                raw = await response.content.read(MAX_HTML_BYTES + 1)
                if len(raw) > MAX_HTML_BYTES:
                    raw = raw[:MAX_HTML_BYTES]
                html = raw.decode(response.charset or "utf-8", "backslashreplace")
                return {
                    "status": response.status,
                    "html": html,
                    "headers": dict(response.headers),
                    "cookies": {key: value.value for key, value in response.cookies.items()},
                    "final_url": str(response.url),
                    "error": "",
                }
    except asyncio.TimeoutError:
        return {"status": 0, "html": "", "headers": {}, "cookies": {}, "final_url": url, "error": "timeout"}
    except Exception as exc:
        logger.debug("Challenge-aware fetch failed for %s: %s", url, exc)
        return {"status": 0, "html": "", "headers": {}, "cookies": {}, "final_url": url, "error": str(exc)}


def _apply_ai_actions(actions: Any) -> Tuple[Dict[str, str], bool, bool]:
    """Translate whitelisted AI actions into headers / browser flag / sleep."""
    headers: Dict[str, str] = {}
    use_browser = False
    wait = False
    if not isinstance(actions, list):
        return headers, use_browser, wait
    for action in actions[:6]:
        if not isinstance(action, dict):
            continue
        kind = str(action.get("type") or "").casefold()
        if kind == "retry_with_headers" and isinstance(action.get("headers"), dict):
            for key, value in action["headers"].items():
                key_text = str(key)
                if key_text.casefold() in SAFE_HEADER_NAMES:
                    clean = re.sub(r"[\r\n\x00]", "", str(value))[:300]
                    if clean:
                        headers[key_text] = clean
        elif kind == "browser_retry":
            use_browser = True
        elif kind == "wait_and_retry":
            wait = True
    return headers, use_browser, wait


async def ai_challenge_decision(
    ai_client: Any,
    analysis: Dict[str, Any],
    url: str,
    attempts: List[Dict[str, Any]],
) -> Dict[str, Any]:
    if ai_client is None:
        return {}
    contract = json_contract(
        '{"actions":[{"type":"retry_with_headers|browser_retry|wait_and_retry|manual_required",'
        '"headers":{"User-Agent":"...","Accept-Language":"..."},"reason":"short"}],'
        '"notes":"short"}'
    )
    user = (
        "A web target returned an anti-bot challenge. Choose only safe, non-destructive "
        "actions. Allowed actions: retry_with_headers (only User-Agent, Accept, "
        "Accept-Language, Referer, Sec-Fetch-*), browser_retry (headless browser), "
        "wait_and_retry, manual_required. Never propose cookies, authorization headers, "
        "credential use, POST requests, or code execution.\n"
        f"{contract}\n"
        + wrap_untrusted("challenge analysis", {
            "url": url,
            "analysis": analysis,
            "attempts": attempts[-3:],
        }, limit=4000)
    )
    try:
        payload = await ai_client.complete_json(
            system_prompt("Decide how to handle an anti-bot challenge without attacking the target."),
            user,
            action="cloudflare-assist",
        )
        return payload
    except Exception as exc:
        logger.warning("AI challenge assistance failed: %s", exc)
        return {}


async def fetch_with_challenge_handling(
    url: str,
    *,
    timeout: int = 15,
    headers: Optional[Dict[str, str]] = None,
    allow_playwright: bool = True,
    ai_client: Any = None,
    ai_assist: bool = False,
    allowed_private_networks: Optional[List[Any]] = None,
) -> Dict[str, Any]:
    """Fetch a URL, handling Cloudflare/JS challenges deterministically first.

    The Playwright path is the existing deterministic bypass. AI assistance is
    optional and may only choose from a fixed set of safe retry actions.
    """
    if not await check_url_safety(url, allowed_private_networks=allowed_private_networks):
        return {
            "status": 0,
            "html": "",
            "headers": {},
            "cookies": {},
            "final_url": url,
            "error": "URL blocked by SSRF protection",
            "challenge": {"is_challenge": False},
            "attempts": [],
            "used_browser": False,
            "ai_assisted": False,
        }

    attempts: List[Dict[str, Any]] = []
    result = await _direct_get(url, timeout=timeout, headers=headers)
    analysis = classify_challenge(result["status"], result["html"], result["headers"])
    attempts.append({
        "method": "direct",
        "status": result["status"],
        "challenge": analysis.get("provider"),
    })
    if not analysis.get("is_challenge"):
        return {
            **result,
            "challenge": analysis,
            "attempts": attempts,
            "used_browser": False,
            "ai_assisted": False,
        }

    if analysis.get("js_cookie"):
        match = JS_COOKIE_PATTERN.search(result["html"] or "")
        if match:
            cookie = {match.group(1): match.group(2)}
            retry = await _direct_get(url, timeout=timeout, headers=headers, cookies=cookie)
            retry_analysis = classify_challenge(retry["status"], retry["html"], retry["headers"])
            attempts.append({"method": "js_cookie", "status": retry["status"], "challenge": retry_analysis.get("provider")})
            result, analysis = retry, retry_analysis
            if not analysis.get("is_challenge"):
                return {
                    **result,
                    "challenge": analysis,
                    "attempts": attempts,
                    "used_browser": False,
                    "ai_assisted": False,
                }

    used_browser = False
    if allow_playwright:
        try:
            bypass = CloudflareBypass(timeout=max(15, int(timeout)), use_playwright=True)
            html, response_headers, cookies, status, final_url = await bypass.bypass_cloudflare(url, headers)
            if html:
                browser_analysis = classify_challenge(status, html, response_headers)
                attempts.append({"method": "playwright", "status": status, "challenge": browser_analysis.get("provider")})
                used_browser = True
                result = {
                    "status": status,
                    "html": html,
                    "headers": response_headers,
                    "cookies": cookies,
                    "final_url": final_url,
                    "error": "",
                }
                analysis = browser_analysis
                if not analysis.get("is_challenge"):
                    return {
                        **result,
                        "challenge": analysis,
                        "attempts": attempts,
                        "used_browser": True,
                        "ai_assisted": False,
                    }
        except Exception as exc:
            logger.debug("Playwright challenge handling failed: %s", exc)
            attempts.append({"method": "playwright", "status": 0, "error": str(exc)[:200]})

    ai_assisted = False
    if ai_assist and ai_client is not None:
        decision = await ai_challenge_decision(ai_client, analysis, url, attempts)
        if decision:
            ai_assisted = True
            extra_headers, ai_browser, wait = _apply_ai_actions(decision.get("actions"))
            if wait:
                await asyncio.sleep(3)
            if extra_headers:
                retry = await _direct_get(url, timeout=timeout, headers={**(headers or {}), **extra_headers})
                retry_analysis = classify_challenge(retry["status"], retry["html"], retry["headers"])
                attempts.append({
                    "method": "ai_headers",
                    "status": retry["status"],
                    "challenge": retry_analysis.get("provider"),
                })
                result, analysis = retry, retry_analysis
                if not analysis.get("is_challenge"):
                    return {
                        **result,
                        "challenge": analysis,
                        "attempts": attempts,
                        "used_browser": used_browser,
                        "ai_assisted": True,
                        "ai_decision": decision,
                    }
            if ai_browser and allow_playwright:
                try:
                    bypass = CloudflareBypass(timeout=max(20, int(timeout)), use_playwright=True)
                    html, response_headers, cookies, status, final_url = await bypass.bypass_cloudflare(url, headers)
                    retry_analysis = classify_challenge(status, html, response_headers)
                    attempts.append({
                        "method": "ai_playwright",
                        "status": status,
                        "challenge": retry_analysis.get("provider"),
                    })
                    if html:
                        result = {
                            "status": status,
                            "html": html,
                            "headers": response_headers,
                            "cookies": cookies,
                            "final_url": final_url,
                            "error": "",
                        }
                        analysis = retry_analysis
                except Exception as exc:
                    attempts.append({"method": "ai_playwright", "status": 0, "error": str(exc)[:200]})

    return {
        **result,
        "challenge": analysis,
        "attempts": attempts,
        "used_browser": used_browser,
        "ai_assisted": ai_assisted,
    }

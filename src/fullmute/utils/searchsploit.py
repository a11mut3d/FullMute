import subprocess
import re
import json
import time
from typing import Any, List, Dict, Optional, Tuple
from fullmute.utils.logger import setup_logger
from fullmute.utils.persistent_cache import PersistentCache
from fullmute.utils.sploitus import (
    DEFAULT_TIMEOUT as SPLOITUS_DEFAULT_TIMEOUT,
    search_sploitus_with_status,
)

logger = setup_logger()



CVE_PATTERN = re.compile(r'^CVE-\d{4}-\d{4,}$')
SPLOITUS_BATCH_BUDGET = 45.0
_PATH_EXTENSION_RE = re.compile(
    r'\.(?:txt|py|rb|pl|go|js|php|c|cpp|html?|pdf|sh|md|zip|tar\.gz)(?:$|[?#])',
    re.IGNORECASE,
)


def validate_cve(cve_id: str) -> bool:
    if not cve_id or not isinstance(cve_id, str):
        return False
    return bool(CVE_PATTERN.match(cve_id))


def extract_exploit_id(path: str) -> Optional[str]:
    """Extract an Exploit-DB ID from a searchsploit path.

    searchsploit paths end with the numeric ID, usually followed by an
    extension (e.g. ``java/remote/51183.txt``). Matching the basename avoids
    accidentally treating unrelated numbers in the path as exploit IDs.
    """
    if not path:
        return None
    normalized = str(path).strip().replace('\\', '/')
    basename = normalized.rsplit('/', 1)[-1]
    match = re.match(r'^(\d{3,7})(?:\.[A-Za-z0-9._-]+)?$', basename)
    if match:
        return match.group(1)
    # Some paths use the exploit ID as a directory component.
    match = re.search(r'/(\d{3,7})(?:/|$)', normalized)
    if match:
        return match.group(1)
    return None


def _exploitdb_entry(cve_id: str, title: str, path: str, **metadata: Any) -> Dict:
    exploit_id = metadata.get('exploit_id') or extract_exploit_id(path)
    if exploit_id is not None:
        exploit_id = str(exploit_id)
    edb_url = (
        f"https://www.exploit-db.com/exploits/{exploit_id}"
        if exploit_id else None
    )
    exploit_type = str(metadata.get('exploit_type') or '').strip()
    date_published = str(
        metadata.get('date_published') or metadata.get('date') or ''
    ).strip()
    return {
        'cve_id': cve_id,
        'title': str(title or '').strip(),
        'path': str(path or '').strip(),
        'url': edb_url,
        'source': 'exploitdb',
        'source_type': 'exploitdb',
        'type': exploit_type or 'exploitdb',
        'exploit_type': exploit_type,
        'exploit_id': exploit_id,
        'edb_url': edb_url,
        'date': date_published,
        'date_published': date_published,
        'date_added': str(metadata.get('date_added') or '').strip(),
        'date_updated': str(metadata.get('date_updated') or '').strip(),
        'author': str(metadata.get('author') or '').strip(),
        'platform': str(metadata.get('platform') or '').strip(),
        'codes': str(metadata.get('codes') or '').strip(),
        'verified': metadata.get('verified'),
        'tags': str(metadata.get('tags') or '').strip(),
    }


def parse_searchsploit_output(output: str, cve_id: str) -> List[Dict]:
    exploits: List[Dict] = []
    for raw_line in (output or '').splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith('---') or 'Exploit Title' in line:
            continue
        if line.startswith(('Shellcodes:', 'Papers:', 'Exploits:')):
            continue
        if '|' not in line:
            continue

        title, path = line.rsplit('|', 1)
        title = title.strip()
        path = path.strip()
        if not title or not path:
            continue
        if not (
            _PATH_EXTENSION_RE.search(path)
            or re.search(r'/(\d{3,7})(?:/|$)', path)
            or path.startswith(('/', 'exploits/', 'shellcodes/', 'papers/'))
        ):
            continue

        exploits.append(_exploitdb_entry(cve_id, title, path))
    return exploits


def _parse_json_entry(cve_id: str, item: Dict) -> Dict:
    title = item.get('Title') or item.get('title') or ''
    path = item.get('Path') or item.get('path') or ''
    exploit_id = (
        item.get('EDB-ID')
        or item.get('EDB ID')
        or item.get('edb_id')
        or item.get('id')
    )
    return _exploitdb_entry(
        cve_id,
        title,
        path,
        exploit_id=exploit_id,
        exploit_type=item.get('Type') or item.get('type') or '',
        platform=item.get('Platform') or item.get('platform') or '',
        date=item.get('Date_Published') or item.get('Date') or item.get('date') or '',
        date_published=(
            item.get('Date_Published')
            or item.get('Date')
            or item.get('date_published')
            or ''
        ),
        date_added=item.get('Date_Added') or item.get('date_added') or '',
        date_updated=item.get('Date_Updated') or item.get('date_updated') or '',
        author=item.get('Author') or item.get('author') or '',
        codes=item.get('Codes') or item.get('codes') or '',
        verified=item.get('Verified'),
        tags=item.get('Tags') or item.get('tags') or '',
    )


def _load_searchsploit_json(output: str) -> Optional[Dict]:
    text = (output or '').strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError):
        # Be tolerant of warnings printed before the JSON document.
        start = text.find('{')
        end = text.rfind('}')
        if start == -1 or end <= start:
            return None
        try:
            parsed = json.loads(text[start:end + 1])
        except (TypeError, ValueError):
            return None
    return parsed if isinstance(parsed, dict) else None


def search_sploit_with_status(cve_id: str) -> Tuple[List[Dict], bool]:
    """Search Exploit-DB for one CVE and report whether a source responded.

    The second return value distinguishes a successful empty search from a
    missing/broken searchsploit installation so failures are not cached.
    """
    if not validate_cve(cve_id):
        logger.warning(f"Invalid CVE ID format: {cve_id}")
        return [], False

    attempts = (
        ['searchsploit', '-j', '--cve', cve_id],
        ['searchsploit', '--cve', cve_id],
    )
    for index, args in enumerate(attempts):
        try:
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=30,
                shell=False,
            )
        except FileNotFoundError:
            logger.warning("searchsploit command not found")
            return [], False
        except subprocess.TimeoutExpired:
            logger.warning(f"searchsploit timeout for {cve_id}")
            return [], False
        except Exception as e:
            logger.debug(f"searchsploit invocation error for {cve_id}: {e}")
            continue

        out = (result.stdout or '').strip()
        if index == 0:
            parsed = _load_searchsploit_json(out)
            if parsed is not None:
                entries = (
                    parsed.get('RESULTS_EXPLOIT')
                    if 'RESULTS_EXPLOIT' in parsed
                    else parsed.get('RESULTS')
                )
                if not isinstance(entries, list):
                    entries = []
                exploits = [
                    _parse_json_entry(cve_id, entry)
                    for entry in entries
                    if isinstance(entry, dict)
                ]
                return exploits, True
            # Not JSON; some builds may have emitted text despite -j.
            if out:
                parsed_text = parse_searchsploit_output(out, cve_id)
                if parsed_text:
                    return parsed_text, True
            continue

        if out:
            exploits = parse_searchsploit_output(out, cve_id)
            return exploits, True
        if result.returncode == 0:
            return [], True

    logger.debug(f"No exploits found for {cve_id}")
    return [], False


def search_sploit(cve_id: str) -> List[Dict]:
    """Search for exploits for a single CVE using searchsploit."""
    exploits, _ = search_sploit_with_status(cve_id)
    return exploits


def _dedupe_exploits(exploits: List[Dict]) -> List[Dict]:
    seen = set()
    unique = []
    for exploit in exploits:
        if not isinstance(exploit, dict):
            continue
        exploit_id = str(exploit.get('exploit_id') or '').strip()
        url = str(
            exploit.get('url')
            or exploit.get('edb_url')
            or exploit.get('path')
            or ''
        ).strip()
        title = str(exploit.get('title') or '').strip().casefold()
        if exploit_id:
            key = ('edb', exploit_id)
        elif url.startswith(('http://', 'https://')):
            key = ('url', url.rstrip('/').casefold())
        else:
            key = ('title', title)
        if key in seen:
            continue
        seen.add(key)
        unique.append(exploit)
    return unique


def _search_exploits_with_status(
    cve_id: str,
    include_sploitus: bool = True,
    sploitus_timeout: float = SPLOITUS_DEFAULT_TIMEOUT,
) -> Tuple[List[Dict], bool]:
    """Search all configured exploit sources for one CVE.

    The boolean reports whether at least one source was actually reachable, so
    callers can avoid caching an empty result caused by a network failure.
    """
    if not validate_cve(cve_id):
        logger.warning(f"Invalid CVE ID format: {cve_id}")
        return [], False

    exploits, source_available = search_sploit_with_status(cve_id)

    if include_sploitus:
        sploitus_exploits, sploitus_ok = search_sploitus_with_status(
            cve_id,
            timeout=sploitus_timeout,
        )
        exploits = list(exploits)
        exploits.extend(sploitus_exploits)
        source_available = source_available or sploitus_ok

    return _dedupe_exploits(exploits), source_available


def search_all_exploits(
    cve_id: str,
    include_sploitus: bool = True,
    sploitus_timeout: float = SPLOITUS_DEFAULT_TIMEOUT,
) -> List[Dict]:
    """Search Exploit-DB (searchsploit) and Sploitus for a single CVE."""
    exploits, _ = _search_exploits_with_status(
        cve_id,
        include_sploitus=include_sploitus,
        sploitus_timeout=sploitus_timeout,
    )
    return exploits


def search_sploit_batch(
    cve_list: List[str],
    cache_db_path: Optional[str] = None,
    cache_ttl: int = 86400,
    include_sploitus: bool = True,
    sploitus_timeout: float = SPLOITUS_DEFAULT_TIMEOUT,
) -> Dict[str, List[Dict]]:
    results = {}
    cache = PersistentCache(cache_db_path, "cve_exploits")
    negative_ttl = min(cache_ttl, 3600)
    sploitus_deadline = time.monotonic() + SPLOITUS_BATCH_BUDGET
    budget_logged = False

    for cve_id in cve_list:
        if validate_cve(cve_id):
            use_sploitus = include_sploitus and time.monotonic() < sploitus_deadline
            if include_sploitus and not use_sploitus and not budget_logged:
                logger.warning(
                    "Sploitus time budget of %.0fs exhausted; "
                    "continuing with exploit-db only",
                    SPLOITUS_BATCH_BUDGET,
                )
                budget_logged = True
            cache_version = f"v3|sploitus={int(use_sploitus)}|"
            cache_key = f"{cache_version}{cve_id.upper()}"
            cached = cache.get(cache_key)
            if cached is not None:
                results[cve_id] = cached
                continue
            try:
                exploits, source_available = _search_exploits_with_status(
                    cve_id,
                    include_sploitus=use_sploitus,
                    sploitus_timeout=sploitus_timeout,
                )
            except Exception as e:
                logger.debug(f"Error searching exploits for {cve_id}: {e}")
                exploits, source_available = [], False
            results[cve_id] = exploits
            if source_available:
                cache.set(
                    cache_key,
                    exploits,
                    cache_ttl if exploits else negative_ttl,
                )
            if exploits:
                sources = sorted({
                    str(exploit.get('source'))
                    for exploit in exploits
                    if isinstance(exploit, dict) and exploit.get('source')
                })
                logger.info(
                    f"Found {len(exploits)} exploits for {cve_id} "
                    f"({', '.join(sources) or 'unknown source'})"
                )
        else:
            logger.warning(f"Skipping invalid CVE: {cve_id}")
            results[cve_id] = []

    return results

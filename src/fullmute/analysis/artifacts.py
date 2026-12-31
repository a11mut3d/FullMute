import base64
import os
import re
import shutil
import tempfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import aiohttp

from fullmute.ai.config import AISettings
from fullmute.ai.redaction import redact_text
from fullmute.analysis.cloudflare import (
    classify_challenge,
    fetch_with_challenge_handling,
)
from fullmute.analysis.sandbox import SandboxLimits, run_sandboxed, walk_workspace
from fullmute.analysis.secrets import (
    inventory_dependencies,
    is_probably_text,
    read_text_file,
    scan_history_secrets,
    scan_secrets_in_tree,
    scan_static_findings,
    scan_text_artifact,
)
from fullmute.utils.http_client import check_url_safety
from fullmute.utils.logger import setup_logger

logger = setup_logger()

GIT_PATHS = ("/.git/HEAD", "/.git/config", "/.git/COMMIT_EDITMSG", "/.git/packed-refs")
TEXT_EXTENSIONS = {
    ".env", ".ini", ".conf", ".config", ".yml", ".yaml", ".json", ".xml",
    ".php", ".py", ".js", ".ts", ".rb", ".go", ".java", ".sql", ".txt",
    ".md", ".log", ".bak", ".old", ".backup", ".properties", ".toml",
}
ARCHIVE_EXTENSIONS = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war"}
SENSITIVE_FILENAMES = {
    ".env": ("environment file", "high"),
    ".env.local": ("environment file", "high"),
    ".env.production": ("environment file", "critical"),
    "wp-config.php": ("WordPress configuration", "critical"),
    "config.php": ("PHP configuration", "high"),
    "configuration.php": ("Joomla configuration", "critical"),
    "settings.py": ("Python settings", "medium"),
    "docker-compose.yml": ("Docker Compose configuration", "medium"),
    "id_rsa": ("SSH private key", "critical"),
    ".npmrc": ("npm credentials", "high"),
    ".pypirc": ("PyPI credentials", "high"),
    ".aws/credentials": ("AWS credentials", "critical"),
    ".htpasswd": ("password file", "high"),
    "backup.sql": ("database backup", "critical"),
}
MAX_OBJECTS = 300
MAX_OBJECT_BYTES = 2 * 1024 * 1024
MAX_LOOSE_TOTAL = 15 * 1024 * 1024


def artifact_config(config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    section = (config or {}).get("artifacts", {}) or {}
    return {
        "git_dumper_binary": section.get("git_dumper_binary", "git-dumper"),
        "git_dump_enabled": bool(section.get("git_dump_enabled", True)),
        "git_history": bool(section.get("git_history", True)),
        "timeout": int(section.get("timeout", 180)),
        "max_per_scan": int(section.get("max_per_scan", 8)),
        "max_files": int(section.get("max_files", 5000)),
        "max_total_bytes": int(section.get("max_total_bytes", 50 * 1024 * 1024)),
        "max_text_file_bytes": int(section.get("max_text_file_bytes", 256 * 1024)),
        "store_secret_values": bool(section.get("store_secret_values", True)),
        "semgrep_enabled": bool(section.get("semgrep_enabled", False)),
        "semgrep_binary": section.get("semgrep_binary", "semgrep"),
        "semgrep_timeout": int(section.get("semgrep_timeout", 120)),
        "max_history_commits": int(section.get("max_history_commits", 50)),
    }


def _origin(target_url: str) -> str:
    parsed = urlparse(target_url if "://" in target_url else f"https://{target_url}")
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Artifact target must be an http(s) host")
    return f"{parsed.scheme}://{parsed.netloc}"


def _artifact_url(target_url: str, artifact_path: str) -> str:
    parsed = urlparse(target_url if "://" in target_url else f"https://{target_url}")
    if artifact_path.startswith(("http://", "https://")):
        candidate = urlparse(artifact_path)
        if candidate.netloc and candidate.netloc != parsed.netloc:
            raise ValueError("Artifact URL must belong to the scanned host")
        return artifact_path
    origin = _origin(target_url)
    if not artifact_path.startswith("/"):
        artifact_path = "/" + artifact_path
    return urljoin(origin + "/", artifact_path.lstrip("/"))


def classify_artifact(artifact_path: str) -> Tuple[str, str, str]:
    """Return (kind, description, severity)."""
    path = urlparse(str(artifact_path or "")).path or "/"
    lowered = path.casefold().rstrip("/")
    filename = path.rsplit("/", 1)[-1].casefold()
    if "/.git" in lowered or lowered.endswith("/.git"):
        return "git", "Exposed Git repository", "critical"
    if filename in SENSITIVE_FILENAMES:
        description, severity = SENSITIVE_FILENAMES[filename]
        return "env" if filename.startswith(".env") else "config", description, severity
    suffix = Path(filename).suffix
    if suffix in ARCHIVE_EXTENSIONS:
        return "archive", "Exposed archive (not extracted automatically)", "high"
    if suffix == ".sql" or "dump" in filename:
        return "backup", "Potential database backup", "critical"
    if suffix in TEXT_EXTENSIONS:
        return "file", "Exposed text/config file", "medium"
    return "file", "Exposed sensitive file", "medium"


async def _fetch_raw(url: str, timeout: int, max_bytes: int) -> Optional[bytes]:
    if not await check_url_safety(url):
        return None
    client_timeout = aiohttp.ClientTimeout(total=max(5, timeout))
    try:
        async with aiohttp.ClientSession(timeout=client_timeout) as session:
            async with session.get(url, ssl=False, allow_redirects=True) as response:
                if response.status != 200:
                    return None
                data = await response.content.read(max_bytes + 1)
                if len(data) > max_bytes:
                    return None
                return data
    except Exception as exc:
        logger.debug("Raw artifact fetch failed for %s: %s", url, exc)
        return None


def _parse_loose_object(data: bytes) -> Optional[Tuple[str, bytes]]:
    try:
        decompressed = zlib.decompress(data)
    except zlib.error:
        return None
    header, _, body = decompressed.partition(b"\x00")
    parts = header.split(b" ", 1)
    if len(parts) != 2:
        return None
    return parts[0].decode("ascii", "replace"), body


async def _fetch_git_object(origin: str, object_hash: str, timeout: int) -> Optional[Tuple[str, bytes]]:
    if not re.fullmatch(r"[0-9a-f]{40}", object_hash or ""):
        return None
    url = f"{origin}/.git/objects/{object_hash[:2]}/{object_hash[2:]}"
    data = await _fetch_raw(url, timeout, MAX_OBJECT_BYTES)
    if not data:
        return None
    return _parse_loose_object(data)


async def _builtin_git_dump(
    origin: str,
    destination: str,
    timeout: int,
    max_files: int,
) -> Dict[str, Any]:
    """Limited pure-Python fallback for repositories with loose objects.

    It cannot handle packed-only repositories, but it confirms exposure and
    recovers source files when the server exposes loose Git objects.
    """
    metadata: Dict[str, Any] = {
        "method": "builtin-loose-objects",
        "objects_fetched": 0,
        "files_written": 0,
        "limitations": [
            "Packed Git objects are not supported by the built-in dumper.",
            "History beyond the default branch tip is not reconstructed.",
        ],
    }
    head = await _fetch_raw(f"{origin}/.git/HEAD", timeout, 4096)
    if not head:
        metadata["error"] = "Could not read .git/HEAD"
        return metadata
    head_text = head.decode("utf-8", "replace").strip()
    commit_hash = ""
    if head_text.startswith("ref:"):
        ref_path = head_text.split(":", 1)[1].strip()
        if not re.fullmatch(r"refs/[A-Za-z0-9_./\-]+", ref_path):
            metadata["error"] = "Unsafe ref path in .git/HEAD"
            return metadata
        ref_data = await _fetch_raw(f"{origin}/.git/{ref_path}", timeout, 4096)
        if ref_data:
            commit_hash = ref_data.decode("ascii", "replace").strip()
        if not commit_hash:
            packed = await _fetch_raw(f"{origin}/.git/packed-refs", timeout, 256 * 1024)
            if packed:
                for line in packed.decode("utf-8", "replace").splitlines():
                    parts = line.split()
                    if len(parts) == 2 and parts[1] == ref_path:
                        commit_hash = parts[0]
                        break
    elif re.fullmatch(r"[0-9a-f]{40}", head_text):
        commit_hash = head_text

    if not re.fullmatch(r"[0-9a-f]{40}", commit_hash or ""):
        metadata["error"] = "Could not resolve the default branch commit"
        return metadata

    objects_left = MAX_OBJECTS
    total_bytes = 0
    visited = set()
    commits: List[Dict[str, Any]] = []

    async def fetch_commit(current_hash: str) -> Optional[Tuple[str, bytes]]:
        nonlocal objects_left
        if objects_left <= 0 or current_hash in visited:
            return None
        visited.add(current_hash)
        obj = await _fetch_git_object(origin, current_hash, timeout)
        if not obj or obj[0] != "commit":
            return None
        objects_left -= 1
        metadata["objects_fetched"] += 1
        return obj

    root_commit = await fetch_commit(commit_hash)
    if not root_commit:
        metadata["error"] = "Default branch commit object is not available as a loose object"
        return metadata

    async def walk_tree(tree_hash: str, prefix: str, depth: int) -> None:
        nonlocal objects_left, total_bytes
        if depth > 12 or objects_left <= 0:
            return
        obj = await _fetch_git_object(origin, tree_hash, timeout)
        if not obj or obj[0] != "tree":
            return
        objects_left -= 1
        metadata["objects_fetched"] += 1
        body = obj[1]
        index = 0
        while index < len(body) and objects_left > 0:
            space = body.find(b" ", index)
            nul = body.find(b"\x00", space + 1)
            if space == -1 or nul == -1 or nul + 21 > len(body):
                break
            mode = body[index:space].decode("ascii", "replace")
            name = body[space + 1:nul].decode("utf-8", "replace")
            child_hash = body[nul + 1:nul + 21].hex()
            index = nul + 21
            if not name or name in (".", "..") or "/" in name or "\\" in name:
                continue
            relative = f"{prefix}{name}" if not prefix else f"{prefix}/{name}"
            if mode.startswith("40000") or mode == "040000":
                await walk_tree(child_hash, relative, depth + 1)
                continue
            if metadata["files_written"] >= max_files:
                continue
            blob = await _fetch_git_object(origin, child_hash, timeout)
            if not blob or blob[0] != "blob":
                continue
            objects_left -= 1
            metadata["objects_fetched"] += 1
            if not is_probably_text(blob[1][:4096]):
                continue
            if total_bytes + len(blob[1]) > MAX_LOOSE_TOTAL:
                continue
            target = Path(destination) / relative
            try:
                resolved = target.resolve()
                if not str(resolved).startswith(str(Path(destination).resolve())):
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(blob[1])
                total_bytes += len(blob[1])
                metadata["files_written"] += 1
            except OSError:
                continue

    commit_obj = root_commit
    tree_hash = ""
    message_lines: List[str] = []
    for line in commit_obj[1].split(b"\n"):
        text = line.decode("utf-8", "replace")
        if text.startswith("tree "):
            tree_hash = text.split(" ", 1)[1].strip()
        elif text.startswith("parent "):
            continue
        elif not text.strip() and message_lines:
            continue
        elif tree_hash and text:
            message_lines.append(text)

    if tree_hash:
        await walk_tree(tree_hash, "", 0)

    commits.append({
        "hash": commit_hash,
        "message": " ".join(message_lines)[:300],
    })
    metadata["head"] = head_text[:200]
    metadata["branch"] = commit_hash
    metadata["commits"] = commits
    return metadata


def _run_git(repo: str, args: List[str], limits: SandboxLimits) -> str:
    git_args = [
        "git",
        "-c", "safe.directory=*",
        "-c", "core.fsmonitor=false",
        "-c", "protocol.ext.allow=never",
        "-c", "gc.auto=0",
        "-C", repo,
        *args,
    ]
    result = run_sandboxed(git_args, repo, limits)
    if result.timed_out:
        logger.warning("Git command timed out in artifact analysis: %s", args[:2])
    return result.stdout if result.returncode == 0 else ""


def _analyze_git_repository(
    repo: str,
    cfg: Dict[str, Any],
    source: Dict[str, Any],
) -> Dict[str, Any]:
    limits = SandboxLimits(
        timeout=max(30, int(cfg["timeout"])),
        max_output_bytes=2 * 1024 * 1024,
    )
    history_enabled = bool(cfg["git_history"])
    commit_count = 0
    branches: List[str] = []
    commits: List[Dict[str, Any]] = []
    history_secrets: List[Dict[str, Any]] = []
    remotes: List[str] = []

    if os.path.isdir(os.path.join(repo, ".git")):
        count_text = _run_git(repo, ["rev-list", "--all", "--count"], limits).strip()
        if count_text.isdigit():
            commit_count = int(count_text)
        branch_text = _run_git(repo, ["branch", "--all", "--no-color"], limits)
        branches = [line.strip().lstrip("* ").strip() for line in branch_text.splitlines() if line.strip()][:30]

        if history_enabled and commit_count:
            log_text = _run_git(
                repo,
                [
                    "log", "--all", "--date=short",
                    "--format=%H%x09%an%x09%ae%x09%ad%x09%s",
                    f"--max-count={min(200, max(10, cfg['max_history_commits'] * 4))}",
                ],
                limits,
            )
            for line in log_text.splitlines()[:200]:
                parts = line.split("\t")
                if len(parts) < 5:
                    continue
                commits.append({
                    "hash": parts[0][:40],
                    "author": parts[1][:120],
                    "email": _mask_email(parts[2]),
                    "date": parts[3][:20],
                    "subject": parts[4][:200],
                })

            diff_text = _run_git(
                repo,
                [
                    "log", "-p", "--all", "--no-color", "--no-ext-diff",
                    "--unified=0", "--diff-filter=ACMRT",
                    f"--max-count={max(1, int(cfg['max_history_commits']))}",
                ],
                limits,
            )
            history_secrets = scan_history_secrets(diff_text)

    config_path = os.path.join(repo, ".git", "config")
    config_text = read_text_file(config_path, max_bytes=128 * 1024) or ""
    for match in re.finditer(r"(?m)^\s*url\s*=\s*(.+)$", config_text):
        remote, _ = redact_text(match.group(1).strip())
        remotes.append(remote[:300])

    files = walk_workspace(
        repo,
        max_files=int(cfg["max_files"]),
        max_total_bytes=int(cfg["max_total_bytes"]),
    )
    secrets = scan_secrets_in_tree(repo, max_files=int(cfg["max_files"]))
    static_findings = scan_static_findings(repo, max_files=int(cfg["max_files"]))
    dependencies = inventory_dependencies(repo, max_files=int(cfg["max_files"]))

    semgrep_findings: List[Dict[str, Any]] = []
    if cfg.get("semgrep_enabled"):
        semgrep_findings = _run_semgrep(repo, cfg)

    summary = {
        "commit_count": commit_count,
        "branches": branches,
        "commits": commits[:100],
        "remotes": remotes,
        "files_scanned": len(files),
        "history_secrets": history_secrets,
        "semgrep": semgrep_findings,
    }
    return {
        **source,
        "status": "analyzed",
        "summary": summary,
        "secrets": secrets,
        "static_findings": static_findings,
        "dependencies": dependencies,
        "history": {
            "commit_count": commit_count,
            "commits": commits[:100],
            "secrets_found": len(history_secrets),
        },
    }


def _run_semgrep(repo: str, cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    binary = shutil.which(str(cfg.get("semgrep_binary") or "semgrep"))
    if not binary:
        return []
    result = run_sandboxed(
        [binary, "--config", "auto", "--json", "--quiet", "--timeout", "30", repo],
        repo,
        SandboxLimits(
            timeout=max(30, int(cfg.get("semgrep_timeout", 120))),
            max_output_bytes=4 * 1024 * 1024,
        ),
        env={"SEMGREP_SEND_METRICS": "off"},
    )
    if result.timed_out:
        return []
    import json

    try:
        payload = json.loads(result.stdout or "{}")
    except ValueError:
        return []
    findings = []
    for item in payload.get("results", [])[:200]:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") or {}
        message, _ = redact_text(str(extra.get("message") or "")[:300])
        findings.append({
            "rule": str(item.get("check_id") or "")[:200],
            "severity": str(extra.get("severity") or "INFO").lower(),
            "path": str(item.get("path") or "").replace(repo, "", 1).lstrip("/")[:300],
            "line": (item.get("start") or {}).get("line"),
            "snippet": message,
        })
    return findings


def _mask_email(email: str) -> str:
    email = str(email or "")
    if "@" not in email:
        return email[:120]
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked_local = "*" * max(1, len(local))
    else:
        masked_local = f"{local[0]}***{local[-1]}"
    return f"{masked_local}@{domain}"


async def probe_git_exposure(
    target_url: str,
    *,
    timeout: int = 15,
    ai_client: Any = None,
    ai_assist: bool = False,
) -> Dict[str, Any]:
    origin = _origin(target_url)
    evidence: List[Dict[str, Any]] = []
    exposed = False

    for path in GIT_PATHS:
        url = origin + path
        result = await fetch_with_challenge_handling(
            url,
            timeout=timeout,
            allow_playwright=True,
            ai_client=ai_client,
            ai_assist=ai_assist,
        )
        html = result.get("html") or ""
        status = result.get("status") or 0
        snippet = html[:300] if html else ""
        indicators = []
        if path == "/.git/HEAD" and status == 200 and (
            html.lstrip().startswith("ref:")
            or re.fullmatch(r"[0-9a-f]{40}\s*", html or "")
        ):
            exposed = True
            indicators.append("head")
        if path == "/.git/config" and status == 200 and "[core]" in html.casefold():
            exposed = True
            indicators.append("config")
        if path == "/.git/packed-refs" and status == 200 and "refs/" in html:
            indicators.append("packed-refs")
        if path == "/.git/COMMIT_EDITMSG" and status == 200 and html.strip():
            indicators.append("commit-message")
        if indicators:
            snippet, _ = redact_text(snippet)
        evidence.append({
            "path": path,
            "status": status,
            "indicators": indicators,
            "challenge": (result.get("challenge") or {}).get("provider"),
            "sample": snippet[:300],
        })

    return {
        "origin": origin,
        "exposed": exposed,
        "evidence": evidence,
    }


async def analyze_git_artifact(
    target_url: str,
    *,
    settings: AISettings,
    cfg: Dict[str, Any],
    ai_client: Any = None,
    artifact_path: str = "/.git/",
) -> Dict[str, Any]:
    origin = _origin(target_url)
    probe = await probe_git_exposure(
        origin,
        timeout=min(30, max(8, settings.timeout // 2)),
        ai_client=ai_client,
        ai_assist=bool(settings.cloudflare_assist and ai_client is not None),
    )
    result: Dict[str, Any] = {
        "artifact": artifact_path,
        "url": f"{origin}/.git/",
        "kind": "git",
        "description": "Exposed Git repository",
        "severity": "critical",
        "exposed": probe["exposed"],
        "status": "not_exposed",
        "evidence": probe["evidence"],
        "secrets": [],
        "dependencies": [],
        "static_findings": [],
        "history": {},
        "summary": {},
        "notes": [],
        "redactions": 0,
    }
    if not probe["exposed"]:
        result["notes"].append(
            "No valid .git/HEAD or .git/config response was observed. "
            "The path may be protected, removed, or served behind a CDN cache."
        )
        return result

    if not cfg.get("git_dump_enabled", True):
        result["status"] = "exposed_not_analyzed"
        result["notes"].append("Git dump is disabled by configuration.")
        return result

    dump_root = tempfile.mkdtemp(prefix="fullmute-git-")
    destination = os.path.join(dump_root, "repo")
    try:
        binary = shutil.which(str(cfg.get("git_dumper_binary") or "git-dumper"))
        tool = "git-dumper" if binary else "builtin-loose-objects"
        if binary:
            dump_result = run_sandboxed(
                [binary, f"{origin}/.git/", destination],
                dump_root,
                SandboxLimits(
                    timeout=max(30, int(cfg["timeout"])),
                    max_output_bytes=int(cfg.get("max_output_bytes", 1_000_000)),
                ),
                env={"GIT_TERMINAL_PROMPT": "0"},
            )
            if dump_result.timed_out:
                result["notes"].append("git-dumper timed out; evidence may be incomplete.")
            if not os.path.isdir(destination) or not os.listdir(destination):
                result["status"] = "dump_failed"
                result["notes"].append(
                    (dump_result.stderr or dump_result.error or "git-dumper produced no output")[:500]
                )
                return result
        else:
            builtin = await _builtin_git_dump(
                origin,
                destination,
                timeout=min(30, max(8, settings.timeout)),
                max_files=min(1000, int(cfg["max_files"])),
            )
            result["dump"] = builtin
            result["notes"].append(
                "git-dumper is not installed; used the built-in limited loose-object reader."
            )
            if builtin.get("error") or not builtin.get("files_written"):
                result["status"] = "partial"
                if not builtin.get("files_written"):
                    result["notes"].append(
                        "Source files could not be recovered (packed objects or blocked paths). "
                        "Install git-dumper for a full dump."
                    )
                return result

        analysis = _analyze_git_repository(destination, cfg, {
            "dump": result.get("dump", {"method": tool}),
        })
        result.update(analysis)
        result["tool"] = tool
        result["status"] = "analyzed"
        result["severity"] = _artifact_severity(
            result.get("secrets", []),
            result.get("history", {}).get("secrets_found", 0),
            result.get("static_findings", []),
            base="critical",
        )
        result["notes"].append(
            "Repository content is untrusted input. Raw secret values are shown "
            "to the scan owner in the panel, are never sent to AI, and must be "
            "rotated if exposed."
        )
        return result
    finally:
        shutil.rmtree(dump_root, ignore_errors=True)


async def analyze_file_artifact(
    target_url: str,
    artifact_path: str,
    *,
    settings: AISettings,
    cfg: Dict[str, Any],
    ai_client: Any = None,
) -> Dict[str, Any]:
    url = _artifact_url(target_url, artifact_path)
    kind, description, severity = classify_artifact(artifact_path)
    result: Dict[str, Any] = {
        "artifact": artifact_path,
        "url": url,
        "kind": kind,
        "description": description,
        "severity": severity,
        "exposed": False,
        "status": "not_found",
        "secrets": [],
        "static_findings": [],
        "dependencies": [],
        "evidence": [],
        "notes": [],
        "redactions": 0,
    }

    response = await fetch_with_challenge_handling(
        url,
        timeout=min(30, max(8, settings.timeout // 2)),
        allow_playwright=True,
        ai_client=ai_client,
        ai_assist=bool(settings.cloudflare_assist and ai_client is not None),
    )
    result["http_status"] = response.get("status")
    result["challenge"] = response.get("challenge")
    if response.get("error"):
        result["status"] = "error"
        result["notes"].append(str(response["error"])[:300])
        return result

    content = response.get("html") or ""
    if response.get("status") != 200 or not content.strip():
        result["notes"].append("The artifact did not return a usable 200 response.")
        return result

    if kind == "archive":
        result["exposed"] = True
        result["status"] = "exposed_not_extracted"
        result["notes"].append(
            "Archives are intentionally not downloaded or extracted during AI analysis."
        )
        return result

    result["exposed"] = True
    result["status"] = "analyzed"
    result["content_length"] = len(content)
    redacted_content, redactions = redact_text(content[:512 * 1024])
    result["redactions"] = redactions
    # Scan the original content so the authenticated owner can see raw values
    # in the web panel. The stored sample and static snippets stay redacted.
    analysis = scan_text_artifact(content[:512 * 1024], artifact_path)
    result.update(analysis)
    result["sample"] = redacted_content[:2000]
    result["severity"] = _artifact_severity(
        result.get("secrets", []),
        len(result.get("secrets", [])),
        result.get("static_findings", []),
        base=severity,
    )
    result["notes"].append(
        "Only the first part of the artifact was inspected. Raw secret values "
        "are shown to the scan owner in the panel and are never sent to AI."
    )
    return result


def _artifact_severity(
    secrets: List[Dict[str, Any]],
    history_secret_count: int,
    static_findings: List[Dict[str, Any]],
    *,
    base: str = "medium",
) -> str:
    order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    current = base if base in order else "medium"
    for finding in secrets:
        severity = str(finding.get("severity") or "high")
        if order.get(severity, 0) > order[current]:
            current = severity
    if history_secret_count:
        current = "critical"
    for finding in static_findings:
        severity = str(finding.get("severity") or "low")
        if order.get(severity, 0) > order[current]:
            current = severity
    return current


async def analyze_artifact(
    target_url: str,
    artifact_path: str,
    *,
    settings: AISettings,
    config: Optional[Dict[str, Any]] = None,
    ai_client: Any = None,
) -> Dict[str, Any]:
    cfg = artifact_config(config)
    kind, _, _ = classify_artifact(artifact_path)
    if kind == "git":
        return await analyze_git_artifact(
            target_url,
            settings=settings,
            cfg=cfg,
            ai_client=ai_client,
            artifact_path=artifact_path,
        )
    return await analyze_file_artifact(
        target_url,
        artifact_path,
        settings=settings,
        cfg=cfg,
        ai_client=ai_client,
    )

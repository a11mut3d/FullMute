"""Offline analysis helpers for downloaded artifacts.

Everything here works on local files only. No network access and no exploit
execution happens in this module.
"""

import copy
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from fullmute.ai.redaction import find_secrets, redact_text, truncate_text
from fullmute.utils.logger import setup_logger

logger = setup_logger()

TEXT_SAMPLE_BYTES = 256 * 1024
MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024

SKIP_DIRS = {".git/objects", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}

STATIC_RULES: List[Tuple[str, str, re.Pattern, str]] = [
    ("dynamic_code", "high", re.compile(r"\beval\s*\("), "Dynamic code evaluation (eval)"),
    ("dynamic_code", "high", re.compile(r"\bexec\s*\("), "Dynamic code execution (exec)"),
    ("shell_exec", "high", re.compile(r"os\.system\s*\(|subprocess\.[a-z_]+\([^)]*shell\s*=\s*True"), "Shell command execution"),
    ("deserialization", "high", re.compile(r"\b(?:pickle\.loads|yaml\.load\s*\([^,)]*\)|unserialize\s*\()"), "Unsafe deserialization"),
    ("tls_verification", "medium", re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true"), "TLS certificate verification disabled"),
    ("weak_crypto", "medium", re.compile(r"\b(?:md5|sha1)\s*\("), "Weak hash algorithm"),
    ("debug_mode", "medium", re.compile(r"(?i)\bDEBUG\s*=\s*True\b|\bdebug\s*=\s*True\b|display_errors\s*=\s*On"), "Debug mode enabled"),
    ("permissive_cors", "medium", re.compile(r"(?i)access-control-allow-origin\s*[:=]\s*['\"]?\*"), "Wildcard CORS policy"),
    ("xss_sink", "low", re.compile(r"\b(?:innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\()"), "Potential DOM XSS sink"),
    ("world_writable", "medium", re.compile(r"chmod\s+777|mode\s*=\s*0o?777"), "World-writable permissions"),
    ("hardcoded_localhost", "low", re.compile(r"https?://(?:localhost|127\.0\.0\.1)(?::\d+)?"), "Hardcoded local endpoint"),
]

DEPENDENCY_FILES = {
    "package.json": "npm",
    "composer.json": "composer",
    "requirements.txt": "pip",
    "Gemfile.lock": "ruby",
    "go.mod": "go",
    "pom.xml": "maven",
    "Dockerfile": "docker",
}


def is_probably_text(data: bytes) -> bool:
    if not data:
        return True
    if b"\x00" in data[:4096]:
        return False
    sample = data[:4096]
    printable = sum(1 for byte in sample if byte in (9, 10, 13) or 32 <= byte < 127)
    return printable / max(1, len(sample)) > 0.85


def read_text_file(path: str, max_bytes: int = TEXT_SAMPLE_BYTES) -> Optional[str]:
    try:
        stat = Path(path).stat()
        if stat.st_size > MAX_TEXT_FILE_BYTES:
            return None
        with open(path, "rb") as handle:
            data = handle.read(max_bytes)
        if not is_probably_text(data):
            return None
        return data.decode("utf-8", "backslashreplace")
    except (OSError, ValueError):
        return None


def _iter_workspace_files(root: str, max_files: int = 5000) -> Iterable[Tuple[str, str]]:
    base = Path(root)
    seen = 0
    for path in base.rglob("*"):
        if seen >= max_files:
            return
        try:
            if path.is_symlink() or not path.is_file():
                continue
        except OSError:
            continue
        relative = path.relative_to(base).as_posix()
        if any(relative.startswith(prefix) for prefix in SKIP_DIRS):
            continue
        seen += 1
        yield relative, str(path)


def scan_secrets_in_tree(
    root: str,
    *,
    max_files: int = 5000,
    max_findings: int = 200,
    include_values: bool = True,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for relative, full_path in _iter_workspace_files(root, max_files=max_files):
        content = read_text_file(full_path)
        if not content:
            continue
        for finding in find_secrets(
            content, max_matches=25, include_value=include_values,
        ):
            findings.append({**finding, "path": relative})
            if len(findings) >= max_findings:
                return findings
    return findings


def scan_static_findings(
    root: str,
    *,
    max_files: int = 5000,
    max_findings: int = 200,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for relative, full_path in _iter_workspace_files(root, max_files=max_files):
        content = read_text_file(full_path)
        if not content:
            continue
        for line_number, line in enumerate(content.splitlines(), start=1):
            if len(line) > 1000:
                line = line[:1000]
            for rule, severity, pattern, description in STATIC_RULES:
                if not pattern.search(line):
                    continue
                redacted_line, _ = redact_text(line.strip())
                findings.append({
                    "rule": rule,
                    "severity": severity,
                    "description": description,
                    "path": relative,
                    "line": line_number,
                    "snippet": truncate_text(redacted_line, 200),
                })
                if len(findings) >= max_findings:
                    return findings
    return findings


def scan_text_artifact(
    content: str,
    path: str,
    *,
    include_values: bool = True,
) -> Dict[str, Any]:
    secrets = [
        {**finding, "path": path}
        for finding in find_secrets(
            content, max_matches=100, include_value=include_values,
        )
    ]
    static = []
    for line_number, line in enumerate(content.splitlines(), start=1):
        if len(line) > 1000:
            line = line[:1000]
        for rule, severity, pattern, description in STATIC_RULES:
            if pattern.search(line):
                redacted_line, _ = redact_text(line.strip())
                static.append({
                    "rule": rule,
                    "severity": severity,
                    "description": description,
                    "path": path,
                    "line": line_number,
                    "snippet": truncate_text(redacted_line, 200),
                })
    return {
        "secrets": secrets,
        "static_findings": static[:100],
        "line_count": content.count("\n") + 1,
    }


def inventory_dependencies(
    root: str,
    *,
    max_files: int = 5000,
) -> List[Dict[str, Any]]:
    dependencies: List[Dict[str, Any]] = []
    seen = set()

    def add(ecosystem: str, name: str, version: str, source: str) -> None:
        name = str(name or "").strip()
        version = str(version or "").strip()
        if not name:
            return
        key = (ecosystem, name, version)
        if key in seen:
            return
        seen.add(key)
        dependencies.append({
            "ecosystem": ecosystem,
            "name": name[:200],
            "version": version[:80],
            "source": source,
        })

    for relative, full_path in _iter_workspace_files(root, max_files=max_files):
        filename = Path(relative).name
        if filename not in DEPENDENCY_FILES:
            continue
        content = read_text_file(full_path, max_bytes=MAX_TEXT_FILE_BYTES)
        if not content:
            continue
        try:
            if filename == "package.json":
                data = json.loads(content)
                for section in ("dependencies", "devDependencies", "peerDependencies"):
                    for name, version in (data.get(section) or {}).items():
                        add("npm", name, version, relative)
            elif filename == "composer.json":
                data = json.loads(content)
                for section in ("require", "require-dev"):
                    for name, version in (data.get(section) or {}).items():
                        add("composer", name, version, relative)
            elif filename == "requirements.txt":
                for line in content.splitlines():
                    line = line.strip()
                    if not line or line.startswith(("#", "-", "git+", "http")):
                        continue
                    match = re.match(r"([A-Za-z0-9_.\-\[\]]+)\s*([=<>!~]=?\s*[^\s;]+)?", line)
                    if match:
                        add("pip", match.group(1), (match.group(2) or "").strip(), relative)
            elif filename == "Gemfile.lock":
                in_specs = False
                for line in content.splitlines():
                    if line.strip() == "specs:":
                        in_specs = True
                        continue
                    if in_specs and line.startswith("    ") and not line.startswith("      "):
                        match = re.match(r"\s{4}([^\s(]+)\s*\(([^)]+)\)", line)
                        if match:
                            add("ruby", match.group(1), match.group(2), relative)
                    elif in_specs and line and not line.startswith(" "):
                        in_specs = False
            elif filename == "go.mod":
                for match in re.finditer(r"^\s*(?:require\s+)?([^\s]+)\s+v([^\s]+)", content, re.M):
                    add("go", match.group(1), match.group(2), relative)
            elif filename == "pom.xml":
                for match in re.finditer(
                    r"<dependency>.*?<artifactId>([^<]+)</artifactId>\s*<version>([^<]+)</version>.*?</dependency>",
                    content,
                    re.S,
                ):
                    add("maven", match.group(1), match.group(2), relative)
            elif filename == "Dockerfile":
                for match in re.finditer(r"(?im)^\s*FROM\s+([^\s]+)", content):
                    image = match.group(1)
                    name, _, version = image.partition(":")
                    add("docker", name, version, relative)
        except (ValueError, TypeError):
            logger.debug("Could not parse dependency file %s", relative)
    return dependencies


def scan_history_secrets(
    history_diff: str,
    *,
    max_findings: int = 100,
    include_values: bool = True,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    current_file = ""
    current_commit = ""
    for line in history_diff.splitlines():
        if line.startswith("commit "):
            current_commit = line.split(" ", 1)[1].strip()[:40]
        elif line.startswith("+++ b/"):
            current_file = line[6:].strip()
        elif line.startswith(("+", "-")) and not line.startswith(("+++", "---")):
            for finding in find_secrets(
                line[1:], max_matches=5, include_value=include_values,
            ):
                findings.append({
                    **finding,
                    "path": current_file,
                    "commit": current_commit,
                })
                if len(findings) >= max_findings:
                    return findings
    return findings


def strip_secret_values(artifacts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return a deep copy of artifact analyses without raw secret values.

    Raw values are only meant for the authenticated web panel. They must be
    removed before a report is stored, exported, or sent to an AI provider.
    """
    cleaned = copy.deepcopy(artifacts)
    for artifact in cleaned:
        if not isinstance(artifact, dict):
            continue
        for finding in artifact.get("secrets") or []:
            if isinstance(finding, dict):
                finding.pop("value", None)
        summary = artifact.get("summary")
        if isinstance(summary, dict):
            for finding in summary.get("history_secrets") or []:
                if isinstance(finding, dict):
                    finding.pop("value", None)
        history = artifact.get("history")
        if isinstance(history, dict):
            for finding in history.get("secrets") or []:
                if isinstance(finding, dict):
                    finding.pop("value", None)
    return cleaned

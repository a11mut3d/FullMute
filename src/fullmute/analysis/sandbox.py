import os
import resource
import signal
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from fullmute.utils.logger import setup_logger

logger = setup_logger()


@dataclass
class SandboxLimits:
    timeout: int = 180
    max_output_bytes: int = 1_000_000
    cpu_seconds: int = 240
    memory_mb: int = 512
    file_size_mb: int = 64
    max_processes: int = 64


@dataclass
class SandboxResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    truncated: bool = False
    error: str = ""


def _preexec(limits: SandboxLimits):
    def apply() -> None:
        try:
            os.setsid()
        except OSError:
            pass
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds))
        except (ValueError, OSError):
            pass
        try:
            memory = limits.memory_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        except (ValueError, OSError):
            pass
        try:
            file_size = limits.file_size_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_size, file_size))
        except (ValueError, OSError):
            pass
        try:
            resource.setrlimit(
                resource.RLIMIT_NPROC,
                (limits.max_processes, limits.max_processes),
            )
        except (ValueError, OSError):
            pass
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (ValueError, OSError):
            pass

    return apply


def run_sandboxed(
    argv: List[str],
    cwd: str,
    limits: SandboxLimits,
    env: Optional[Dict[str, str]] = None,
) -> SandboxResult:
    """Run a child process with best-effort resource limits.

    This is not a security boundary by itself. It exists so that a compromised
    or hostile downloaded repository cannot exhaust the host while we inspect
    it. Real isolation still requires a disposable container or VM.
    """
    if not argv:
        return SandboxResult(-1, "", "", error="empty command")

    child_env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": cwd,
        "TMPDIR": cwd,
        "LANG": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ASKPASS": "/bin/false",
        "PAGER": "cat",
        "GIT_PAGER": "cat",
    }
    if env:
        child_env.update({str(key): str(value) for key, value in env.items()})

    started = subprocess.Popen
    kwargs = {
        "cwd": cwd,
        "env": child_env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
        "shell": False,
        "text": True,
        "errors": "backslashreplace",
        "preexec_fn": _preexec(limits),
    }

    try:
        started_process = started(argv, **kwargs)
    except FileNotFoundError:
        return SandboxResult(-1, "", "", error=f"command not found: {argv[0]}")
    except Exception as exc:
        logger.debug("Could not start sandboxed command: %s", exc)
        return SandboxResult(-1, "", "", error=str(exc))

    try:
        stdout, stderr = started_process.communicate(timeout=limits.timeout)
        timed_out = False
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(os.getpgid(started_process.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            started_process.kill()
        try:
            stdout, stderr = started_process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            stdout, stderr = "", ""

    truncated = False
    if len(stdout) > limits.max_output_bytes:
        stdout = stdout[:limits.max_output_bytes]
        truncated = True
    if len(stderr) > limits.max_output_bytes:
        stderr = stderr[:limits.max_output_bytes]
        truncated = True

    return SandboxResult(
        returncode=started_process.returncode if started_process.returncode is not None else -1,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        truncated=truncated,
    )


def walk_workspace(
    root: str,
    *,
    max_files: int = 5000,
    max_total_bytes: int = 50 * 1024 * 1024,
) -> List[Dict[str, object]]:
    """List regular files with size caps, without following symlinks."""
    entries: List[Dict[str, object]] = []
    total = 0
    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [
            name for name in dirs
            if not os.path.islink(os.path.join(current_root, name))
        ]
        for name in files:
            path = os.path.join(current_root, name)
            if os.path.islink(path):
                continue
            try:
                stat = os.stat(path)
            except OSError:
                continue
            if not os.path.isfile(path):
                continue
            total += stat.st_size
            entries.append({
                "path": os.path.relpath(path, root),
                "size": stat.st_size,
            })
            if len(entries) >= max_files or total >= max_total_bytes:
                return entries
    return entries

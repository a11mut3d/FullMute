import asyncio
from typing import Any, Dict, Iterable, List, Optional

from fullmute.ai.config import AISettings
from fullmute.ai.prompts import collect_injection_flags
from fullmute.ai.redaction import find_secrets, redact_text
from fullmute.ai.report import build_report, enrich_report_with_ai, render_markdown
from fullmute.ai.triage import triage_exploits
from fullmute.analysis.artifacts import analyze_artifact, artifact_config, classify_artifact
from fullmute.analysis.investigate import ai_refine_investigation, run_investigation
from fullmute.analysis.secrets import scan_text_artifact
from fullmute.utils.logger import setup_logger

logger = setup_logger()

ARTIFACT_PRIORITY = {
    "git": 0,
    "backup": 1,
    "env": 2,
    "config": 3,
    "archive": 4,
    "file": 5,
}


def _sensitive_file_path(file_info: Dict[str, Any]) -> str:
    return str(
        file_info.get("file_path")
        or file_info.get("url")
        or file_info.get("path")
        or ""
    ).strip()


def collect_candidate_artifacts(
    results: List[Dict[str, Any]],
    limit: int = 8,
) -> List[Dict[str, str]]:
    candidates: Dict[str, Dict[str, str]] = {}
    for result in results:
        if not isinstance(result, dict):
            continue
        domain = str(result.get("domain") or "")
        for file_info in result.get("sensitive_files") or []:
            if not isinstance(file_info, dict):
                continue
            verification = str(file_info.get("verification_result") or "")
            if verification.endswith("_endpoint"):
                continue
            path = _sensitive_file_path(file_info)
            if not path:
                continue
            kind, description, severity = classify_artifact(path)
            if kind == "git":
                path = "/.git/"
            key = f"{domain}|{path}"
            if key in candidates:
                continue
            candidates[key] = {
                "domain": domain,
                "path": path,
                "kind": kind,
                "description": description,
                "severity": severity,
                "file_type": str(file_info.get("file_type") or ""),
                "content_sample": str(file_info.get("content_sample") or ""),
                "verification_result": verification,
            }
    ordered = sorted(
        candidates.values(),
        key=lambda item: (
            ARTIFACT_PRIORITY.get(item["kind"], 9),
            item["domain"],
            item["path"],
        ),
    )
    return ordered[:max(1, min(20, int(limit)))]


def _merge_findings(primary: Iterable[Dict[str, Any]], extra: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    merged: List[Dict[str, Any]] = []
    seen = set()
    for item in list(primary) + list(extra):
        if not isinstance(item, dict):
            continue
        key = (item.get("type"), item.get("fingerprint"))
        if key in seen:
            continue
        seen.add(key)
        merged.append(item)
    return merged


def _sample_artifact(candidate: Dict[str, str]) -> Dict[str, Any]:
    sample = candidate.get("content_sample") or ""
    redacted, redactions = redact_text(sample)
    # Analyse the original sample so raw values are available in the panel;
    # the evidence snippet below stays redacted.
    analysis = scan_text_artifact(sample, candidate["path"]) if sample else {
        "secrets": [],
        "static_findings": [],
        "line_count": 0,
    }
    return {
        "domain": candidate["domain"],
        "artifact": candidate["path"],
        "url": "",
        "kind": candidate["kind"],
        "description": candidate["description"],
        "severity": candidate["severity"],
        "exposed": bool(candidate.get("verification_result") == "verified" or sample),
        "status": "sample_only",
        "evidence": [
            {
                "path": candidate["path"],
                "status": "verified" if candidate.get("verification_result") == "verified" else "unknown",
                "indicators": [candidate.get("file_type") or candidate["kind"]],
                "sample": redacted[:300],
            }
        ],
        "secrets": analysis.get("secrets", []),
        "static_findings": analysis.get("static_findings", []),
        "dependencies": [],
        "history": {},
        "summary": {},
        "notes": [],
        "redactions": redactions,
    }


async def analyze_sensitive_artifacts(
    results: List[Dict[str, Any]],
    settings: AISettings,
    config: Optional[Dict[str, Any]] = None,
    ai_client: Any = None,
) -> List[Dict[str, Any]]:
    cfg = artifact_config(config)
    limit = int(cfg.get("max_per_scan", 8))
    candidates = collect_candidate_artifacts(results, limit=limit)
    artifacts: List[Dict[str, Any]] = []

    semaphore = asyncio.Semaphore(3)

    async def analyze(candidate: Dict[str, str]) -> None:
        base = _sample_artifact(candidate)
        async with semaphore:
            try:
                analysis = await analyze_artifact(
                    candidate["domain"],
                    candidate["path"],
                    settings=settings,
                    config=config,
                    ai_client=ai_client,
                )
            except Exception as exc:
                logger.warning(
                    "Artifact analysis failed for %s/%s: %s",
                    candidate["domain"], candidate["path"], exc,
                )
                analysis = {
                    **base,
                    "status": "error",
                    "notes": [f"Artifact analysis failed: {str(exc)[:200]}"],
                }
            else:
                analysis["secrets"] = _merge_findings(
                    analysis.get("secrets", []), base.get("secrets", []),
                )
                analysis["static_findings"] = _merge_findings(
                    analysis.get("static_findings", []), base.get("static_findings", []),
                )
                if not analysis.get("evidence"):
                    analysis["evidence"] = base.get("evidence", [])
                if analysis.get("status") in {"not_found", "error"}:
                    analysis.setdefault("notes", []).append(
                        "Live artifact fetch did not confirm the finding; the scanner sample is shown instead."
                    )
            analysis["domain"] = candidate["domain"]
            if not analysis.get("url"):
                analysis["url"] = candidate["path"]
            artifacts.append(analysis)

    await asyncio.gather(*(analyze(candidate) for candidate in candidates))
    artifacts.sort(
        key=lambda item: (
            ARTIFACT_PRIORITY.get(item.get("kind"), 9),
            item.get("artifact", ""),
        )
    )
    return artifacts


async def analyze_scan(
    scan_id: Optional[int],
    results: List[Dict[str, Any]],
    settings: AISettings,
    config: Optional[Dict[str, Any]] = None,
    ai_client: Any = None,
) -> Dict[str, Any]:
    """Run artifact analysis, exploit triage and report generation.

    AI is optional. Every stage has a deterministic fallback so the report is
    still produced when the provider is unavailable.
    """
    effective_client = ai_client if settings.usable else None
    cfg = artifact_config(config)

    artifacts: List[Dict[str, Any]] = []
    if settings.artifact_analysis:
        artifacts = await analyze_sensitive_artifacts(
            results, settings, config, effective_client,
        )

    investigation: Dict[str, Any] = {"enabled": False, "requests": [], "signals": [], "notes": []}
    if settings.allow_additional_requests:
        domains = []
        for result in results:
            domain = str(result.get("domain") or "").strip()
            if domain and domain not in domains:
                domains.append(domain)
        if domains:
            technologies = {}
            for result in results:
                if str(result.get("domain") or "") != domains[0]:
                    continue
                technologies = result.get("technologies") or {}
                break
            investigation = await run_investigation(
                domains[0], technologies, settings, effective_client,
            )
            if effective_client is not None:
                refinement = await ai_refine_investigation(
                    effective_client, domains[0], investigation,
                )
                if refinement:
                    investigation["ai_refinement"] = refinement

    triage = await triage_exploits(
        results,
        settings,
        effective_client if settings.exploit_triage else None,
    )

    report = build_report(scan_id, results, artifacts, investigation, triage, settings)
    report["injection_flags"] = _collect_injection_flags(results, artifacts, investigation)
    report["settings"] = {
        "artifact_analysis": settings.artifact_analysis,
        "exploit_triage": settings.exploit_triage,
        "additional_requests": settings.allow_additional_requests,
        "cloudflare_assist": settings.cloudflare_assist,
        "model": settings.model if effective_client else None,
    }
    report["artifact_limits"] = {
        "max_per_scan": int(cfg.get("max_per_scan", 8)),
        "git_dumper": cfg.get("git_dumper_binary"),
        "git_dump_enabled": cfg.get("git_dump_enabled"),
    }

    if effective_client is not None:
        report = await enrich_report_with_ai(report, settings, effective_client)
        report["markdown"] = render_markdown(report)

    return report


def _collect_injection_flags(
    results: List[Dict[str, Any]],
    artifacts: List[Dict[str, Any]],
    investigation: Dict[str, Any],
) -> List[str]:
    values: List[Any] = []
    for result in results:
        for cve in result.get("cves") or []:
            if isinstance(cve, dict):
                values.append(cve.get("description"))
                for exploit in cve.get("exploits") or []:
                    if isinstance(exploit, dict):
                        values.append(exploit.get("title"))
                        values.append(exploit.get("description"))
        for file_info in result.get("sensitive_files") or []:
            if isinstance(file_info, dict):
                values.append(file_info.get("content_sample"))
                values.append(file_info.get("file_path"))
    for artifact in artifacts:
        values.append(artifact.get("sample"))
        values.extend(artifact.get("notes") or [])
        values.append((artifact.get("summary") or {}).get("history_secrets"))
    values.append((investigation or {}).get("notes"))
    return collect_injection_flags(values)

"""Web-facing orchestration for the optional AI analysis.

The AI client is created here so that audit records, secret redaction and
settings resolution stay in one place. All heavy analysis still happens in the
provider-agnostic ``fullmute.analysis`` modules.
"""

import asyncio
import copy
import json
from pathlib import Path
from typing import Any, Dict, Optional

from fullmute.ai.client import AIClient
from fullmute.ai.config import load_ai_settings
from fullmute.analysis.artifacts import artifact_config
from fullmute.analysis.secrets import strip_secret_values
from fullmute.analysis.service import analyze_scan
from fullmute.utils.logger import setup_logger
from fullmute.web.database import (
    create_ai_report,
    get_ai_artifact_analyses,
    get_ai_report,
    get_or_create_user_settings,
    get_scan_results,
    list_ai_reports,
    log_ai_audit,
    save_ai_artifact_analysis,
)

logger = setup_logger()

ANALYSIS_TIMEOUT = 600


def load_app_config() -> Dict[str, Any]:
    candidates = [
        Path(__file__).resolve().parents[3] / "config.yaml",
        Path.cwd() / "config.yaml",
    ]
    for path in candidates:
        if not path.exists():
            continue
        try:
            import yaml
            with open(path, "r", encoding="utf-8") as handle:
                payload = yaml.safe_load(handle) or {}
            return payload if isinstance(payload, dict) else {}
        except Exception as exc:
            logger.warning("Could not load %s for AI settings: %s", path, exc)
    return {}


def get_ai_settings_for_user(user_id: int):
    settings = get_or_create_user_settings(user_id) or {}
    return load_ai_settings(settings, load_app_config())


def _load_scan_results(scan_id: int) -> list:
    results = get_scan_results(scan_id) or []
    # Older scans may not have result_path JSON. Fall back to the scanner
    # database so AI analysis still works for them.
    needs_fallback = [
        result for result in results
        if not result.get("technologies")
        and not result.get("cves")
        and not result.get("sensitive_files")
        and result.get("domain")
    ]
    if needs_fallback:
        try:
            from fullmute.web.api.reports import get_domain_results
        except Exception:
            get_domain_results = None
        if get_domain_results is not None:
            for result in needs_fallback:
                try:
                    fallback = get_domain_results(result["domain"])
                except Exception as exc:
                    logger.debug("Scanner DB fallback failed for %s: %s", result["domain"], exc)
                    continue
                if not isinstance(fallback, dict):
                    continue
                result["technologies"] = fallback.get("technologies", [])
                result["cves"] = fallback.get("cves", [])
                result["sensitive_files"] = fallback.get("sensitive_files", [])
                result["default_credentials"] = fallback.get("default_credentials", [])
                result["open_ports"] = fallback.get("open_ports", [])
                result["exploits"] = fallback.get("exploits", {})
    return results


def load_scan_results(scan_id: int) -> list:
    """Public wrapper used by the CLI report command."""
    return _load_scan_results(scan_id)


def _audit_callback(user_id: int, scan_id: int, model: str):
    def audit(**fields: Any) -> None:
        log_ai_audit(
            user_id=user_id,
            scan_id=scan_id,
            action=fields.get("action", ""),
            model=model,
            status=fields.get("status", ""),
            prompt_chars=fields.get("prompt_chars", 0),
            response_chars=fields.get("response_chars", 0),
            error=fields.get("error", ""),
        )
    return audit


def sanitize_report_for_storage(report: Dict[str, Any]) -> Dict[str, Any]:
    """Remove raw secret values from a report before it is stored/exported.

    Raw values stay only in ``ai_artifact_analyses`` for the authenticated
    web panel; reports, Markdown and CLI output remain redacted.
    """
    stored = copy.deepcopy(report)
    stored["artifacts"] = strip_secret_values(stored.get("artifacts") or [])
    for finding in stored.get("findings") or []:
        if isinstance(finding, dict) and isinstance(finding.get("artifact"), dict):
            finding["artifact"] = strip_secret_values([finding["artifact"]])[0]
    return stored


async def run_scan_ai_analysis(
    scan_id: int,
    user_id: int,
    *,
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run optional AI analysis for a stored scan and persist the result."""
    app_config = config or load_app_config()
    user_settings = get_or_create_user_settings(user_id) or {}
    settings = load_ai_settings(user_settings, app_config)
    if not settings.enabled:
        raise ValueError("AI analysis is disabled in user settings")

    results = _load_scan_results(scan_id)
    if not results:
        raise ValueError("Scan has no stored results to analyse")

    ai_client = None
    if settings.usable:
        ai_client = AIClient(
            settings,
            audit=_audit_callback(user_id, scan_id, settings.model),
        )

    try:
        report = await asyncio.wait_for(
            analyze_scan(
                scan_id,
                results,
                settings,
                app_config,
                ai_client,
            ),
            timeout=ANALYSIS_TIMEOUT,
        )
    finally:
        if ai_client is not None:
            await ai_client.close()

    artifacts = report.get("artifacts", [])
    if not artifact_config(app_config).get("store_secret_values", True):
        artifacts = strip_secret_values(artifacts)
    for artifact in artifacts:
        save_ai_artifact_analysis(scan_id, artifact, user_id=user_id)

    stored_report = sanitize_report_for_storage(report)
    report_id = create_ai_report(
        scan_id,
        stored_report,
        user_id=user_id,
        status="completed",
    )
    if report_id is None:
        raise RuntimeError("Could not persist the AI report")
    stored_report["report_id"] = report_id
    return stored_report


async def maybe_run_auto_analysis(scan_id: int, user_id: int) -> None:
    """Run analysis automatically after a scan when the user opted in."""
    try:
        settings = get_ai_settings_for_user(user_id)
        if not (settings.enabled and settings.auto_analyze):
            return
        await run_scan_ai_analysis(scan_id, user_id)
        logger.info("Automatic AI analysis completed for scan %s", scan_id)
    except Exception as exc:
        logger.warning("Automatic AI analysis failed for scan %s: %s", scan_id, exc)


def get_stored_report(scan_id: int, report_id: Optional[int] = None) -> Optional[Dict[str, Any]]:
    return get_ai_report(scan_id, report_id=report_id)


def list_stored_reports(scan_id: int, limit: int = 20) -> list:
    return list_ai_reports(scan_id, limit=limit)


def get_stored_artifacts(scan_id: int) -> Dict[str, Any]:
    return {
        "scan_id": scan_id,
        "artifacts": get_ai_artifact_analyses(scan_id),
    }


def report_markdown(report: Optional[Dict[str, Any]]) -> str:
    if not report:
        return ""
    if report.get("markdown"):
        return str(report["markdown"])
    try:
        return json.dumps(report, ensure_ascii=False, indent=2, default=str)
    except (TypeError, ValueError):
        return ""

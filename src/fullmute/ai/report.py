import copy
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fullmute.ai.config import AISettings
from fullmute.ai.prompts import json_contract, system_prompt, wrap_untrusted
from fullmute.ai.redaction import redact_structure, truncate_text
from fullmute.ai.triage import triage_markdown
from fullmute.utils.logger import setup_logger

logger = setup_logger()

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_LABEL = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}

REMEDIATION_BY_KIND = {
    "git": [
        "Remove the .git directory from the web root and redeploy from a clean build artifact.",
        "Rotate every credential, token, and key found in the repository and its history.",
        "Review commit history for deleted secrets; deletion alone does not revoke them.",
        "Add a deny rule for dotfiles and version-control paths at the reverse proxy.",
    ],
    "env": [
        "Remove the exposed environment file from the web root.",
        "Rotate all credentials and API keys contained in it.",
        "Store runtime secrets in a secret manager or environment variables, not in served files.",
    ],
    "config": [
        "Remove the exposed configuration file or restrict it to authenticated access.",
        "Rotate any credentials, database passwords, and signing keys it contains.",
        "Move secrets to a secret manager and rebuild the deployment.",
    ],
    "backup": [
        "Remove downloadable backups from the web root.",
        "Store backups in access-controlled object storage, never in a served directory.",
        "Rotate credentials present in the backup.",
    ],
    "archive": [
        "Remove the archive from the web root and audit its contents offline.",
        "Rotate credentials if the archive contains configuration or source code.",
    ],
    "file": [
        "Restrict or remove the exposed file from public access.",
        "Rotate any secrets it contains and review its disclosure impact.",
    ],
}


def _severity(value: Any) -> str:
    text = str(value or "").casefold()
    return text if text in SEVERITY_ORDER else "info"


def _max_severity(severities: List[str]) -> str:
    highest = 0
    for severity in severities:
        highest = max(highest, SEVERITY_ORDER.get(_severity(severity), 0))
    return SEVERITY_LABEL[highest]


def _finding_id(prefix: str, *parts: Any) -> str:
    raw = ":".join(str(part or "") for part in parts)
    clean = re.sub(r"[^A-Za-z0-9_.:@/\-]+", "-", raw)
    return f"{prefix}:{clean[:180]}"


def _public_artifact(artifact: Dict[str, Any]) -> Dict[str, Any]:
    """Copy an artifact without raw secret values for report findings."""
    view = copy.deepcopy(artifact)
    for finding in view.get("secrets") or []:
        if isinstance(finding, dict):
            finding.pop("value", None)
    summary = view.get("summary")
    if isinstance(summary, dict) and "history_secrets" in summary:
        summary["history_secrets"] = [
            {key: value for key, value in finding.items() if key != "value"}
            if isinstance(finding, dict) else finding
            for finding in (summary.get("history_secrets") or [])
        ]
    history = view.get("history")
    if isinstance(history, dict) and "secrets" in history:
        history["secrets"] = [
            {key: value for key, value in finding.items() if key != "value"}
            if isinstance(finding, dict) else finding
            for finding in (history.get("secrets") or [])
        ]
    return view


def _artifact_findings(artifacts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings = []
    for artifact in artifacts:
        artifact_path = str(artifact.get("artifact") or artifact.get("url") or "")
        kind = str(artifact.get("kind") or "file")
        severity = _severity(artifact.get("severity"))
        summary = artifact.get("summary") or {}
        secrets = artifact.get("secrets") or []
        history = artifact.get("history") or {}
        evidence = []
        if artifact.get("exposed"):
            evidence.append(f"Artifact reachable at {artifact.get('url') or artifact_path}")
        if kind == "git":
            if summary.get("commit_count"):
                evidence.append(f"Git history contains {summary['commit_count']} commit(s)")
            if summary.get("branches"):
                evidence.append(f"Branches: {', '.join(summary['branches'][:8])}")
            if summary.get("files_scanned"):
                evidence.append(f"Files recovered and scanned: {summary['files_scanned']}")
            if summary.get("remotes"):
                evidence.append(f"Remotes: {', '.join(summary['remotes'][:3])}")
        if secrets:
            evidence.append(f"Secrets detected in working tree: {len(secrets)}")
        if history.get("secrets_found"):
            evidence.append(f"Secrets detected in history diffs: {history['secrets_found']}")
        if artifact.get("dependencies"):
            evidence.append(f"Dependencies inventoried: {len(artifact['dependencies'])}")
        if artifact.get("static_findings"):
            evidence.append(f"Static analysis findings: {len(artifact['static_findings'])}")
        if artifact.get("notes"):
            evidence.extend(str(note)[:300] for note in artifact["notes"][:4])

        secret_types = sorted({str(item.get("type")) for item in secrets if isinstance(item, dict)})
        if secret_types:
            evidence.append(f"Secret types: {', '.join(secret_types[:10])}")

        findings.append({
            "id": _finding_id("artifact", artifact_path),
            "type": "sensitive_artifact",
            "title": f"{artifact.get('description') or 'Exposed artifact'}: {artifact_path}",
            "severity": severity,
            "target": artifact.get("url") or artifact_path,
            "evidence": evidence[:12] or ["Artifact was confirmed but could not be fully analysed."],
            "risk": _artifact_risk(kind, severity),
            "remediation": REMEDIATION_BY_KIND.get(kind, REMEDIATION_BY_KIND["file"]),
            "chain": {
                "technology": "web root",
                "cve": None,
                "exploit": None,
                "validation": (
                    "Probe the artifact over HTTP, dump it in an isolated workspace, "
                    "and scan the copy without executing repository code."
                ),
            },
            "secret_count": len(secrets),
            "artifact": _public_artifact(artifact),
        })
    return findings


def _artifact_risk(kind: str, severity: str) -> str:
    if kind == "git":
        return (
            "A reachable .git directory exposes source code, commit metadata, internal "
            "hostnames, and historical secrets. It is a direct path to credential theft "
            "and further intrusion."
        )
    if severity in {"critical", "high"}:
        return (
            "The file is reachable without authentication and may disclose credentials, "
            "internal configuration, or customer data."
        )
    return "The file is publicly reachable and may reveal implementation details useful to an attacker."


def _cve_findings(triage: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings = []
    for item in triage.get("items", []):
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cve_id") or "")
        technology = str(item.get("technology") or "unknown technology")
        version = str(item.get("version") or "")
        severity = _severity(item.get("severity"))
        if severity == "info" and item.get("exploitability") == "high":
            severity = "high"
        exploits = item.get("exploit_assessment") or []
        evidence = [
            f"Technology: {technology} {version}".strip(),
            f"CVE: {cve_id}",
            f"Applicability: {item.get('applicability')} "
            f"(confidence {int(round((item.get('confidence') or 0) * 100))}%)",
            f"Exploitability: {item.get('exploitability')}",
        ]
        if item.get("version_range_confirmed"):
            evidence.append("NVD version range matched the detected version.")
        if item.get("preconditions"):
            evidence.append(f"Preconditions: {', '.join(item['preconditions'])}")
        if exploits:
            evidence.append(f"Public exploit references: {len(exploits)}")
            for exploit in exploits[:5]:
                evidence.append(
                    f"{exploit.get('source') or 'unknown'}: "
                    f"{exploit.get('title') or exploit.get('url')}"
                )
        if item.get("reasoning"):
            evidence.append(f"Triage: {item['reasoning']}")

        remediation = item.get("recommended_validation") or []
        remediation = list(remediation) + [
            "Apply the vendor patch or upgrade to a fixed release.",
            "If patching is delayed, disable the affected component or restrict access.",
            "Verify the fix by re-running a non-destructive version check.",
        ]

        findings.append({
            "id": _finding_id("cve", cve_id, technology, version),
            "type": "cve",
            "title": f"{cve_id} in {technology} {version}".strip(),
            "severity": severity,
            "target": item.get("domain") or "",
            "cvss_score": item.get("cvss_score"),
            "evidence": evidence[:14],
            "risk": (
                f"{item.get('exploitability', 'unknown').capitalize()} exploitability. "
                "Public references do not prove the target is exploitable; they raise "
                "the priority of manual validation."
            ),
            "remediation": list(dict.fromkeys(remediation))[:10],
            "chain": {
                "technology": f"{technology} {version}".strip(),
                "cve": cve_id,
                "exploit": exploits[0].get("url") if exploits else None,
                "validation": (
                    "Confirm version and configuration, prefer a matching Nuclei "
                    "template or version check, and reproduce only in an isolated lab."
                ),
            },
            "triage": item,
        })
    return findings


def _technology_count(technologies: Any) -> int:
    if isinstance(technologies, dict):
        count = 0
        for key, items in technologies.items():
            if str(key).startswith("_"):
                continue
            if isinstance(items, (list, dict)):
                count += len(items)
        return count
    if isinstance(technologies, list):
        return len(technologies)
    return 0


def _credential_findings(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings = []
    for result in results:
        for credential in result.get("default_credentials") or []:
            if not isinstance(credential, dict):
                continue
            login_url = str(credential.get("login_url") or "")
            username = str(credential.get("username") or "")
            findings.append({
                "id": _finding_id("credential", login_url, username),
                "type": "default_credential",
                "title": f"Default credentials accepted at {login_url}",
                "severity": "critical",
                "target": login_url,
                "evidence": [
                    f"Login URL: {login_url}",
                    f"Username: {username}",
                    "Password: [redacted]",
                    f"Detection reason: {credential.get('detection_reason') or 'login accepted'}",
                ],
                "risk": "An attacker can authenticate with publicly known credentials and gain the access of that account.",
                "remediation": [
                    "Change the default password immediately.",
                    "Disable or restrict the administrative interface.",
                    "Enforce unique credentials and multi-factor authentication.",
                ],
                "chain": {
                    "technology": "authentication form",
                    "cve": None,
                    "exploit": None,
                    "validation": "The scanner observed a successful login with default credentials.",
                },
            })
    return findings


def build_deterministic_report(
    scan_id: Optional[int],
    results: List[Dict[str, Any]],
    artifacts: List[Dict[str, Any]],
    investigation: Dict[str, Any],
    triage: Dict[str, Any],
    settings: AISettings,
) -> Dict[str, Any]:
    findings = []
    findings.extend(_credential_findings(results))
    findings.extend(_artifact_findings(artifacts))
    findings.extend(_cve_findings(triage))
    findings.sort(
        key=lambda item: (
            -SEVERITY_ORDER.get(item.get("severity"), 0),
            item.get("title", ""),
        )
    )

    stats = {
        "targets": len([r for r in results if isinstance(r, dict)]),
        "technologies": sum(
            _technology_count(r.get("technologies"))
            for r in results if isinstance(r, dict)
        ),
        "cves": sum(len(r.get("cves") or []) for r in results),
        "exploit_references": sum(
            len(r.get("exploits", {})) if isinstance(r.get("exploits"), dict) else 0
            for r in results
        ),
        "sensitive_files": sum(len(r.get("sensitive_files") or []) for r in results),
        "artifacts_analyzed": len(artifacts),
        "artifacts_with_secrets": len([
            artifact for artifact in artifacts
            if artifact.get("secrets") or (artifact.get("history") or {}).get("secrets_found")
        ]),
        "triage_items": len(triage.get("items") or []),
    }
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        severity_counts[_severity(finding.get("severity"))] += 1
    overall = _max_severity([finding.get("severity") for finding in findings])

    headline = (
        "Critical exposure requires immediate action"
        if overall == "critical"
        else "High-risk findings require prompt validation"
        if overall == "high"
        else "Moderate findings should be reviewed"
        if overall == "medium"
        else "No high-risk findings were confirmed"
    )
    overview_parts = [
        f"Scan {scan_id if scan_id is not None else ''}".strip(),
        f"{stats['targets']} target(s)",
        f"{stats['cves']} CVE reference(s)",
        f"{stats['sensitive_files']} sensitive file(s)",
        f"{stats['artifacts_analyzed']} artifact(s) analysed",
    ]
    if artifacts:
        overview_parts.append(
            f"{stats['artifacts_with_secrets']} artifact(s) contained secrets"
        )

    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan_id": scan_id,
        "ai_used": False,
        "model": None,
        "summary": {
            "headline": headline,
            "overview": ". ".join(overview_parts) + ".",
            "risk_level": overall,
            "severity_counts": severity_counts,
            "stats": stats,
            "key_risks": [
                {
                    "title": finding["title"],
                    "severity": finding["severity"],
                    "why": finding["risk"],
                }
                for finding in findings[:8]
                if SEVERITY_ORDER.get(finding["severity"], 0) >= 2
            ],
            "remediation_plan": _global_remediation(findings),
            "limitations": [
                "Automated findings require human validation.",
                "CVE applicability is based on detected versions, not proof of exploitation.",
                "Public exploit references are not executed by FullMute.",
                "Only the first part of large artifacts is inspected.",
            ],
        },
        "findings": findings,
        "triage": triage,
        "artifacts": artifacts,
        "investigation": investigation,
        "execution_policy": "No exploit was executed. Validation is manual and lab-only.",
    }


def _global_remediation(findings: List[Dict[str, Any]]) -> List[str]:
    plan = []
    if any(item.get("type") == "default_credential" for item in findings):
        plan.append("Change all default credentials and restrict administrative interfaces.")
    if any(item.get("type") == "sensitive_artifact" for item in findings):
        plan.append("Remove exposed artifacts and rotate every credential they contain.")
        plan.append("Add proxy-level deny rules for .git, dotfiles, backups, and archives.")
    if any(
        item.get("type") == "cve"
        and SEVERITY_ORDER.get(item.get("severity"), 0) >= 3
        for item in findings
    ):
        plan.append("Patch or mitigate high/critical CVEs on internet-facing components.")
    plan.append("Re-scan after remediation and verify that findings no longer reproduce.")
    return list(dict.fromkeys(plan))


def _ai_payload(report: Dict[str, Any]) -> Dict[str, Any]:
    findings = []
    for finding in report.get("findings", [])[:40]:
        findings.append({
            "id": finding.get("id"),
            "type": finding.get("type"),
            "title": finding.get("title"),
            "severity": finding.get("severity"),
            "evidence": [truncate_text(item, 300) for item in finding.get("evidence", [])[:8]],
            "chain": finding.get("chain"),
            "secret_count": finding.get("secret_count"),
        })
    payload = {
        "scan_id": report.get("scan_id"),
        "summary": report.get("summary"),
        "findings": findings,
        "investigation": {
            "signals": (report.get("investigation") or {}).get("signals", [])[:20],
            "notes": (report.get("investigation") or {}).get("notes", [])[:10],
        },
    }
    redacted, _ = redact_structure(payload)
    return redacted


async def enrich_report_with_ai(
    report: Dict[str, Any],
    settings: AISettings,
    ai_client: Any,
) -> Dict[str, Any]:
    if ai_client is None:
        return report
    contract = json_contract(
        '{"headline":"one sentence","overview":"short paragraph",'
        '"risk_level":"low|medium|high|critical",'
        '"key_risks":[{"title":"...","severity":"low|medium|high|critical","why":"..."}],'
        '"remediation_plan":["ordered action"],'
        '"finding_notes":[{"id":"finding id from input","note":"actionable note"}],'
        '"limitations":["..."],"confidence":0.0}'
    )
    user = (
        "Write the executive summary of a defensive security report from the evidence "
        "below. Base every statement on supplied evidence. Do not claim exploitation. "
        "Do not include secret values, only counts and masked references. Prefer concrete "
        "remediation. Risk level must not be lower than the highest severity in the "
        "findings. Use finding ids exactly as provided.\n"
        f"{contract}\n"
        + wrap_untrusted("scan evidence", _ai_payload(report), limit=13000)
    )
    try:
        payload = await ai_client.complete_json(
            system_prompt("Write a concise, evidence-based security report summary."),
            user,
            action="report-summary",
            max_tokens=min(settings.max_tokens, 5000),
        )
    except Exception as exc:
        logger.warning("AI report enrichment failed: %s", exc)
        report["ai_error"] = str(exc)[:300]
        return report

    summary = report.setdefault("summary", {})
    headline = str(payload.get("headline") or "").strip()[:300]
    overview = str(payload.get("overview") or "").strip()[:3000]
    if headline:
        summary["headline"] = headline
    if overview:
        summary["overview"] = overview

    deterministic_rank = SEVERITY_ORDER.get(_severity(summary.get("risk_level")), 0)
    ai_rank = SEVERITY_ORDER.get(_severity(payload.get("risk_level")), 0)
    summary["risk_level"] = SEVERITY_LABEL[max(deterministic_rank, ai_rank)]

    ai_risks = []
    for item in payload.get("key_risks", [])[:10] if isinstance(payload.get("key_risks"), list) else []:
        if not isinstance(item, dict):
            continue
        ai_risks.append({
            "title": str(item.get("title") or "")[:300],
            "severity": _severity(item.get("severity")),
            "why": str(item.get("why") or "")[:800],
        })
    if ai_risks:
        summary["key_risks"] = ai_risks

    remediation = [
        str(item)[:500]
        for item in (payload.get("remediation_plan") or [])[:15]
        if str(item).strip()
    ] if isinstance(payload.get("remediation_plan"), list) else []
    if remediation:
        summary["remediation_plan"] = remediation

    limitations = [
        str(item)[:400]
        for item in (payload.get("limitations") or [])[:12]
        if str(item).strip()
    ] if isinstance(payload.get("limitations"), list) else []
    if limitations:
        summary["limitations"] = list(dict.fromkeys(
            list(summary.get("limitations") or []) + limitations
        ))

    notes = {}
    for item in payload.get("finding_notes", [])[:40] if isinstance(payload.get("finding_notes"), list) else []:
        if not isinstance(item, dict):
            continue
        finding_id = str(item.get("id") or "")
        note = str(item.get("note") or "").strip()[:1000]
        if finding_id and note:
            notes[finding_id] = note
    for finding in report.get("findings", []):
        note = notes.get(finding.get("id"))
        if note:
            finding["ai_note"] = note

    try:
        summary["ai_confidence"] = max(
            0.0, min(1.0, float(payload.get("confidence") or 0))
        )
    except (TypeError, ValueError):
        summary["ai_confidence"] = 0.0

    report["ai_used"] = True
    report["model"] = settings.model
    return report


def render_markdown(report: Dict[str, Any]) -> str:
    summary = report.get("summary") or {}
    lines = [
        f"# FullMute Security Report — Scan #{report.get('scan_id')}",
        "",
        f"Generated: {report.get('generated_at', '')}",
        f"Model: {report.get('model') or 'deterministic only'}",
        f"Risk level: **{str(summary.get('risk_level') or 'info').upper()}**",
        "",
        "## Executive Summary",
        "",
        f"**{summary.get('headline') or 'Security assessment'}**",
        "",
        str(summary.get("overview") or ""),
        "",
    ]

    counts = summary.get("severity_counts") or {}
    if counts:
        lines.extend([
            "| Severity | Findings |",
            "| --- | --- |",
            *[
                f"| {name.capitalize()} | {counts.get(name, 0)} |"
                for name in ("critical", "high", "medium", "low", "info")
            ],
            "",
        ])

    key_risks = summary.get("key_risks") or []
    if key_risks:
        lines.extend(["## Key Risks", ""])
        for risk in key_risks:
            lines.append(
                f"- **[{str(risk.get('severity') or 'info').upper()}] "
                f"{risk.get('title')}** — {risk.get('why')}"
            )
        lines.append("")

    lines.extend(["## Findings", ""])
    findings = report.get("findings") or []
    if not findings:
        lines.append("_No findings were recorded._")
        lines.append("")
    for finding in findings:
        lines.extend([
            f"### [{str(finding.get('severity') or 'info').upper()}] {finding.get('title')}",
            "",
            f"- Type: `{finding.get('type')}`",
            f"- Target: `{finding.get('target') or 'n/a'}`",
        ])
        chain = finding.get("chain") or {}
        if chain:
            lines.append(
                "- Chain: "
                f"{chain.get('technology') or 'n/a'} → "
                f"{chain.get('cve') or 'no CVE'} → "
                f"{chain.get('exploit') or 'no public exploit'} → "
                f"{chain.get('validation') or 'manual validation'}"
            )
        lines.append("")
        lines.append("Evidence:")
        for evidence in finding.get("evidence", [])[:12]:
            lines.append(f"- {evidence}")
        lines.append("")
        lines.append(f"Risk: {finding.get('risk') or ''}")
        lines.append("")
        lines.append("Remediation:")
        for step in finding.get("remediation", [])[:10]:
            lines.append(f"- {step}")
        if finding.get("ai_note"):
            lines.append("")
            lines.append(f"AI note: {finding['ai_note']}")
        lines.append("")

    if report.get("triage", {}).get("items"):
        lines.extend([
            "## Exploit Triage",
            "",
            "FullMute does not execute exploits. The entries below indicate what a "
            "human should verify and where public references exist.",
            "",
            triage_markdown(report["triage"]["items"]),
            "",
        ])

    investigation = report.get("investigation") or {}
    if investigation.get("enabled"):
        lines.extend(["## Additional Read-Only Investigation", ""])
        for request in investigation.get("requests", [])[:20]:
            lines.append(
                f"- `GET {request.get('path')}` → {request.get('status')} "
                f"(challenge: {request.get('challenge') or 'none'})"
            )
        if investigation.get("signals"):
            lines.append("")
            lines.append("Fingerprint signals:")
            for signal in investigation["signals"][:20]:
                lines.append(
                    f"- {signal.get('technology')} "
                    f"{signal.get('version') or ''} via {signal.get('source')}".strip()
                )
        lines.append("")

    remediation = summary.get("remediation_plan") or []
    if remediation:
        lines.extend(["## Remediation Plan", ""])
        for index, step in enumerate(remediation, start=1):
            lines.append(f"{index}. {step}")
        lines.append("")

    limitations = summary.get("limitations") or []
    if limitations:
        lines.extend(["## Limitations", ""])
        for limitation in limitations:
            lines.append(f"- {limitation}")
        lines.append("")

    lines.append("---")
    lines.append(
        "FullMute never executed an exploit. All validation steps are manual, "
        "non-destructive, and must be performed only on systems you are authorised to test."
    )
    return "\n".join(lines)


def build_report(
    scan_id: Optional[int],
    results: List[Dict[str, Any]],
    artifacts: List[Dict[str, Any]],
    investigation: Dict[str, Any],
    triage: Dict[str, Any],
    settings: AISettings,
) -> Dict[str, Any]:
    report = build_deterministic_report(
        scan_id, results, artifacts, investigation, triage, settings,
    )
    report["markdown"] = render_markdown(report)
    return report

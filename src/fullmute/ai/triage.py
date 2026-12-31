import re
from typing import Any, Dict, List, Optional

from fullmute.ai.config import AISettings
from fullmute.ai.prompts import json_contract, system_prompt, wrap_untrusted
from fullmute.ai.redaction import redact_structure, truncate_text
from fullmute.utils.logger import setup_logger

logger = setup_logger()

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4, "info": 0}
MAX_CVES_PER_CALL = 12
MAX_CVES_TOTAL = 60

PARAMETER_KEYWORDS = {
    "authentication": ("authenticat", "login", "admin", "credential", "session"),
    "user_interaction": ("user interaction", "click", "victim", "phishing"),
    "network_position": ("adjacent", "network access", "mitm", "same network"),
    "crafted_request": ("crafted", "malicious request", "payload", "parameter"),
    "file_upload": ("upload", "file write", "unrestricted file"),
    "callback": ("dns", "callback", "out-of-band", "oob"),
    "configuration": ("configuration", "config", "setting", "non-default"),
}

TRUST_BY_SOURCE = {
    "exploitdb": "high",
    "packetstorm": "medium",
    "github": "low",
    "gitee": "low",
    "zdt": "medium",
    "sploitus": "low",
    "unknown": "low",
}


def _score(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _normalize_exploit(exploit: Dict[str, Any]) -> Dict[str, Any]:
    url = (
        exploit.get("url")
        or exploit.get("edb_url")
        or exploit.get("exploit_url")
        or exploit.get("path")
        or ""
    )
    source = str(
        exploit.get("source")
        or exploit.get("source_type")
        or exploit.get("type")
        or "unknown"
    ).casefold()
    return {
        "title": str(exploit.get("title") or exploit.get("name") or "")[:300],
        "url": str(url)[:500],
        "source": source[:60],
        "published": str(exploit.get("published") or exploit.get("date") or "")[:40],
        "language": str(exploit.get("language") or "")[:40],
        "score": exploit.get("score"),
        "epss_score": exploit.get("epss_score"),
        "description": truncate_text(str(exploit.get("description") or ""), 400),
        "trust": TRUST_BY_SOURCE.get(source.split(":")[0], "low"),
    }


def _detect_preconditions(text: str) -> List[str]:
    lowered = str(text or "").casefold()
    detected = []
    for label, keywords in PARAMETER_KEYWORDS.items():
        if any(keyword in lowered for keyword in keywords):
            detected.append(label)
    return detected


def collect_exploit_inputs(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Normalise CVEs and exploits from web scan results."""
    collected: Dict[str, Dict[str, Any]] = {}
    for result in results or []:
        if not isinstance(result, dict):
            continue
        domain = str(result.get("domain") or "")
        cves = result.get("cves") or []
        if isinstance(cves, dict):
            flat = []
            for technology, items in cves.items():
                for item in items or []:
                    if isinstance(item, dict):
                        flat.append({**item, "_technology": technology})
            cves = flat
        if not isinstance(cves, list):
            continue

        exploit_map = result.get("exploits") or {}
        for cve in cves:
            if not isinstance(cve, dict):
                continue
            cve_id = str(cve.get("cve_id") or cve.get("id") or "").strip().upper()
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
                continue
            technology = str(cve.get("tech_name") or cve.get("_technology") or "").strip()
            version = str(cve.get("tech_version") or "").strip()
            confirmed = bool(cve.get("version_range_confirmed", False))
            exploit_items = cve.get("exploits")
            if not isinstance(exploit_items, list):
                exploit_items = exploit_map.get(cve_id, []) if isinstance(exploit_map, dict) else []
            normalized_exploits = [
                _normalize_exploit(item)
                for item in exploit_items
                if isinstance(item, dict)
            ]
            description = truncate_text(str(cve.get("description") or ""), 1200)
            key = f"{cve_id}|{technology.casefold()}|{version}"
            if key in collected:
                existing_urls = {item["url"] for item in collected[key]["exploits"]}
                for exploit in normalized_exploits:
                    if exploit["url"] not in existing_urls:
                        collected[key]["exploits"].append(exploit)
                continue
            collected[key] = {
                "cve_id": cve_id,
                "domain": domain,
                "technology": technology[:200],
                "version": version[:80],
                "severity": str(
                    cve.get("severity")
                    or (cve.get("cvss") or {}).get("severity")
                    or "unknown"
                ).upper(),
                "cvss_score": cve.get("cvss_score")
                if cve.get("cvss_score") not in (None, "")
                else (cve.get("cvss") or {}).get("score"),
                "description": description,
                "version_range_confirmed": confirmed,
                "applicability": str(cve.get("applicability") or "")[:100],
                "exploits": normalized_exploits,
            }
    return list(collected.values())[:MAX_CVES_TOTAL]


def deterministic_triage(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    triaged = []
    for item in items:
        description = item.get("description") or ""
        severity = SEVERITY_ORDER.get(str(item.get("severity") or "").casefold(), 0)
        exploits = item.get("exploits") or []
        epss = max(
            [_score(exploit.get("epss_score")) for exploit in exploits] or [0.0]
        )
        if exploits and (epss >= 0.3 or severity >= SEVERITY_ORDER["high"]):
            exploitability = "high"
        elif exploits:
            exploitability = "medium"
        elif severity >= SEVERITY_ORDER["high"]:
            exploitability = "medium"
        else:
            exploitability = "low"

        if item.get("version_range_confirmed"):
            applicability = "likely"
        elif item.get("version"):
            applicability = "unknown"
        else:
            applicability = "unknown"

        preconditions = _detect_preconditions(description)
        requires_parameters = [
            "target URL",
            "affected version confirmation",
        ]
        if "authentication" in preconditions:
            requires_parameters.append("valid credentials")
        if "callback" in preconditions:
            requires_parameters.append("out-of-band callback endpoint")
        if "crafted_request" in preconditions:
            requires_parameters.append("crafted request parameters")
        if "user_interaction" in preconditions:
            requires_parameters.append("victim interaction")

        assessment = []
        for exploit in exploits:
            assessment.append({
                "title": exploit.get("title", ""),
                "url": exploit.get("url", ""),
                "source": exploit.get("source", "unknown"),
                "trust": exploit.get("trust", "low"),
                "notes": (
                    "Public PoC. Review the code in a disposable lab before use; "
                    "do not run it against production."
                    if exploit.get("url")
                    else "No public link; treat as unverified."
                ),
            })

        validation = [
            "Confirm the installed version and build against the vendor advisory.",
            "Check whether the vulnerable component is reachable and enabled.",
        ]
        if exploits:
            validation.append(
                "Reproduce only on a local replica of the exact version, never on the live target."
            )
        validation.append(
            "Prefer a matching Nuclei template or a non-destructive version check for confirmation."
        )

        triaged.append({
            **item,
            "applicability": applicability,
            "confidence": 0.55 if item.get("version_range_confirmed") else 0.3,
            "exploitability": exploitability,
            "requires_parameters": list(dict.fromkeys(requires_parameters)),
            "preconditions": preconditions,
            "safe_to_validate": True,
            "execution_allowed": False,
            "destructive": None,
            "recommended_validation": validation,
            "manual_checks": [
                "Verify the version string independently of the scanner.",
                "Read the vendor advisory for configuration-specific caveats.",
                "Do not execute public PoCs against a target you do not own.",
            ],
            "exploit_assessment": assessment,
            "reasoning": (
                "Deterministic triage based on CVE metadata and exploit availability; "
                "no AI was used."
            ),
        })
    return triaged


def _build_ai_payload(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    payload = []
    for item in items:
        redacted, _ = redact_structure({
            "cve_id": item.get("cve_id"),
            "technology": item.get("technology"),
            "version": item.get("version"),
            "severity": item.get("severity"),
            "cvss_score": item.get("cvss_score"),
            "description": truncate_text(item.get("description") or "", 700),
            "version_range_confirmed": item.get("version_range_confirmed"),
            "exploits": [
                {
                    "title": exploit.get("title"),
                    "url": exploit.get("url"),
                    "source": exploit.get("source"),
                    "published": exploit.get("published"),
                    "language": exploit.get("language"),
                    "trust": exploit.get("trust"),
                    "description": truncate_text(exploit.get("description") or "", 250),
                }
                for exploit in (item.get("exploits") or [])[:6]
            ],
        })
        payload.append(redacted)
    return payload


def _validate_ai_items(payload: Dict[str, Any], known_ids: set) -> Dict[str, Dict[str, Any]]:
    merged = {}
    for item in payload.get("items", []) if isinstance(payload.get("items"), list) else []:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cve_id") or "").strip().upper()
        if cve_id not in known_ids:
            continue
        applicability = str(item.get("applicability") or "unknown").casefold()
        if applicability not in {"likely", "unlikely", "unknown"}:
            applicability = "unknown"
        exploitability = str(item.get("exploitability") or "unknown").casefold()
        if exploitability not in {"high", "medium", "low", "unknown"}:
            exploitability = "unknown"
        try:
            confidence = max(0.0, min(1.0, float(item.get("confidence") or 0)))
        except (TypeError, ValueError):
            confidence = 0.0

        def clean_list(value: Any, limit: int = 10) -> List[str]:
            if not isinstance(value, list):
                return []
            return [str(entry)[:300] for entry in value[:limit] if str(entry).strip()]

        assessments = []
        for entry in item.get("exploit_assessment", []) if isinstance(item.get("exploit_assessment"), list) else []:
            if not isinstance(entry, dict):
                continue
            assessments.append({
                "title": str(entry.get("title") or "")[:300],
                "url": str(entry.get("url") or "")[:500],
                "source": str(entry.get("source") or "")[:60],
                "trust": str(entry.get("trust") or "low")[:20],
                "notes": truncate_text(str(entry.get("notes") or ""), 400),
            })

        merged[cve_id] = {
            "applicability": applicability,
            "confidence": confidence,
            "exploitability": exploitability,
            "requires_parameters": clean_list(item.get("requires_parameters")),
            "preconditions": clean_list(item.get("preconditions")),
            "safe_to_validate": bool(item.get("safe_to_validate", True)),
            "execution_allowed": False,
            "destructive": bool(item.get("destructive", False)),
            "recommended_validation": clean_list(item.get("recommended_validation"), 12),
            "manual_checks": clean_list(item.get("manual_checks"), 12),
            "exploit_assessment": assessments[:10],
            "reasoning": truncate_text(str(item.get("reasoning") or ""), 800),
        }
    return merged


async def triage_exploits(
    results: List[Dict[str, Any]],
    settings: AISettings,
    ai_client: Any = None,
) -> Dict[str, Any]:
    items = collect_exploit_inputs(results)
    base = deterministic_triage(items)
    response = {
        "items": base,
        "ai_used": False,
        "model": None,
        "injection_flags": [],
        "notes": [],
        "execution_policy": "never auto-execute exploits; validation is manual and lab-only",
    }
    if not settings.exploit_triage or ai_client is None or not items:
        return response

    merged: Dict[str, Dict[str, Any]] = {}
    notes: List[str] = []
    known_ids = {item["cve_id"] for item in items}
    contract = json_contract(
        '{"items":[{"cve_id":"CVE-XXXX-XXXX","applicability":"likely|unlikely|unknown",'
        '"confidence":0.0,"exploitability":"high|medium|low|unknown",'
        '"requires_parameters":["..."],"preconditions":["..."],'
        '"safe_to_validate":true,"destructive":false,'
        '"recommended_validation":["non-destructive step"],'
        '"manual_checks":["..."],'
        '"exploit_assessment":[{"title":"...","url":"...","source":"...",'
        '"trust":"low|medium|high","notes":"..."}],"reasoning":"short"}],'
        '"notes":["short"]}'
    )
    for start in range(0, len(items), MAX_CVES_PER_CALL):
        chunk = items[start:start + MAX_CVES_PER_CALL]
        payload = _build_ai_payload(chunk)
        user = (
            "Triage these CVEs and public exploit references. Decide applicability to "
            "the detected version, what parameters are required, whether a PoC is safe "
            "to validate, and what a human should verify manually. Never assume a CVE is "
            "exploitable just because a PoC exists. Never propose executing exploits "
            "against the live target. Return one item per CVE, using the same cve_id.\n"
            f"{contract}\n"
            + wrap_untrusted("CVE and exploit metadata", payload, limit=11000)
        )
        try:
            result = await ai_client.complete_json(
                system_prompt("Triage exploit applicability without executing anything."),
                user,
                action="exploit-triage",
                max_tokens=min(settings.max_tokens, 4000),
            )
        except Exception as exc:
            logger.warning("AI exploit triage failed: %s", exc)
            response["notes"].append(f"AI triage failed: {str(exc)[:160]}")
            break
        merged.update(_validate_ai_items(result, known_ids))
        for note in result.get("notes", [])[:5] if isinstance(result.get("notes"), list) else []:
            notes.append(str(note)[:300])

    if not merged:
        return response

    final = []
    for item in base:
        ai_item = merged.get(item["cve_id"])
        if not ai_item:
            final.append(item)
            continue
        combined = {**item, **ai_item}
        # Hard safety invariants survive AI output.
        combined["execution_allowed"] = False
        combined["safe_to_validate"] = bool(ai_item.get("safe_to_validate", True))
        if not combined.get("exploit_assessment"):
            combined["exploit_assessment"] = item.get("exploit_assessment", [])
        final.append(combined)
    response.update({
        "items": final,
        "ai_used": True,
        "model": settings.model,
        "notes": notes,
    })
    return response


def triage_markdown(items: List[Dict[str, Any]]) -> str:
    if not items:
        return "_No CVEs with exploit references were found._"
    lines = []
    for item in items:
        lines.append(
            f"### {item.get('cve_id')} — {item.get('technology') or 'unknown'} "
            f"{item.get('version') or ''}".strip()
        )
        lines.append(
            f"- Severity: **{item.get('severity') or 'unknown'}**"
            f" (CVSS {item.get('cvss_score') or 'n/a'})"
        )
        lines.append(f"- Applicability: **{item.get('applicability')}** "
                     f"(confidence {int(round((item.get('confidence') or 0) * 100))}%)")
        lines.append(f"- Exploitability: **{item.get('exploitability')}**")
        if item.get("preconditions"):
            lines.append(f"- Preconditions: {', '.join(item['preconditions'])}")
        if item.get("requires_parameters"):
            lines.append(f"- Required inputs: {', '.join(item['requires_parameters'])}")
        lines.append("- Execution: **denied**; lab-only manual validation")
        for step in item.get("recommended_validation", [])[:5]:
            lines.append(f"  - {step}")
        if item.get("exploit_assessment"):
            lines.append("- Public references:")
            for exploit in item["exploit_assessment"][:6]:
                lines.append(
                    f"  - [{exploit.get('title') or exploit.get('url')}]"
                    f"({exploit.get('url') or '#'}) — {exploit.get('source')}"
                    f", trust {exploit.get('trust')}"
                )
        lines.append("")
    return "\n".join(lines)

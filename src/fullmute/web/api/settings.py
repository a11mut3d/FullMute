from fastapi import APIRouter, Depends, HTTPException, status, Form
from pydantic import BaseModel
from typing import Optional, List

from fullmute.ai.config import normalize_base_url
from fullmute.web.ai_service import get_ai_settings_for_user
from fullmute.web.auth import get_current_user
from fullmute.web.database import (
    get_user_settings, update_user_settings, get_or_create_user_settings
)
from fullmute.web.config import config

router = APIRouter()


class UserSettings(BaseModel):
    nvd_api_key: Optional[str] = ""
    proxy_enabled: bool = False
    proxy_list: Optional[str] = ""
    
    port_scan_enabled: bool = False
    port_scan_with_cves: bool = False
    port_scan_with_exploits: bool = False
    test_default_credentials: bool = False
    search_exploits: bool = False
    nuclei_enabled: bool = False


def _clamp_int(value: int, minimum: int, maximum: int) -> int:
    return max(minimum, min(maximum, value))


@router.get("")
async def get_user_settings_endpoint(current_user: dict = Depends(get_current_user)):
    settings = get_or_create_user_settings(current_user['id'])
    ai_settings = get_ai_settings_for_user(current_user['id'])

    return {
        "nvd_api_key_set": bool(settings.get('nvd_api_key')),
        "nvd_api_key_prefix": settings.get('nvd_api_key', '')[:8] + "..." if settings.get('nvd_api_key') else None,
        "proxy_enabled": settings.get('proxy_enabled', False),
        "proxy_list": settings.get('proxy_list', ''),
        
        "port_scan_enabled": settings.get('port_scan_enabled', False),
        "port_scan_with_cves": settings.get('port_scan_with_cves', False),
        "port_scan_with_exploits": settings.get('port_scan_with_exploits', False),
        "test_default_credentials": settings.get('test_default_credentials', False),
        "search_exploits": settings.get('search_exploits', False),
        "nuclei_enabled": settings.get('nuclei_enabled', False),
        "nuclei_binary": config.nuclei_binary,
        "nuclei_templates_path": config.nuclei_templates_path,
        "nuclei_timeout": config.nuclei_timeout,

        "ai_enabled": ai_settings.enabled,
        "ai_configured": ai_settings.configured,
        "ai_usable": ai_settings.usable,
        "ai_base_url": ai_settings.base_url,
        "ai_model": ai_settings.model,
        "ai_api_key_set": bool(ai_settings.api_key),
        "ai_api_key_prefix": (
            ai_settings.api_key[:6] + "..." if ai_settings.api_key else None
        ),
        "ai_artifact_analysis": ai_settings.artifact_analysis,
        "ai_exploit_triage": ai_settings.exploit_triage,
        "ai_auto_analyze": ai_settings.auto_analyze,
        "ai_allow_additional_requests": ai_settings.allow_additional_requests,
        "ai_cloudflare_assist": ai_settings.cloudflare_assist,
        "ai_semgrep_enabled": ai_settings.semgrep_enabled,
        "ai_max_requests": ai_settings.max_requests,
        "ai_timeout": ai_settings.timeout,
        "ai_provider": ai_settings.provider,
    }


@router.post("")
async def update_user_settings_endpoint(
    nvd_api_key: Optional[str] = Form(None),
    proxy_enabled: bool = Form(False),
    proxy_list: Optional[str] = Form(None),
    port_scan_enabled: bool = Form(False),
    port_scan_with_cves: bool = Form(False),
    port_scan_with_exploits: bool = Form(False),
    test_default_credentials: bool = Form(False),
    search_exploits: bool = Form(False),
    nuclei_enabled: bool = Form(False),
    ai_enabled: bool = Form(False),
    ai_base_url: Optional[str] = Form(None),
    ai_model: Optional[str] = Form(None),
    ai_api_key: Optional[str] = Form(None),
    ai_artifact_analysis: bool = Form(True),
    ai_exploit_triage: bool = Form(True),
    ai_auto_analyze: bool = Form(False),
    ai_allow_additional_requests: bool = Form(False),
    ai_cloudflare_assist: bool = Form(False),
    ai_semgrep_enabled: bool = Form(False),
    ai_max_requests: int = Form(5),
    ai_timeout: int = Form(60),
    current_user: dict = Depends(get_current_user)
):
    
    if proxy_enabled and proxy_list:
        proxies = [p.strip() for p in proxy_list.split('\n') if p.strip()]
        for proxy in proxies:
            if not proxy.startswith(('http://', 'https://', 'socks5://', 'socks4://')):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid proxy format: {proxy}. Must start with http://, https://, socks5://, or socks4://"
                )

    ai_base_url_clean = (ai_base_url or "").strip()
    if ai_base_url_clean:
        try:
            ai_base_url_clean = normalize_base_url(ai_base_url_clean)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid AI base URL: {exc}",
            )

    ai_model_clean = (ai_model or "").strip()[:200]
    ai_key_clean = (ai_api_key or "").strip()

    # The key is write-only: an empty submitted value keeps the existing key.
    # Clearing it explicitly uses DELETE /api/settings/ai-key.
    update_kwargs = dict(
        proxy_enabled=proxy_enabled,
        proxy_list=proxy_list,
        port_scan_enabled=port_scan_enabled,
        port_scan_with_cves=port_scan_with_cves,
        port_scan_with_exploits=port_scan_with_exploits,
        test_default_credentials=test_default_credentials,
        search_exploits=search_exploits,
        nuclei_enabled=nuclei_enabled,
        ai_enabled=ai_enabled,
        ai_base_url=ai_base_url_clean,
        ai_model=ai_model_clean,
        ai_artifact_analysis=ai_artifact_analysis,
        ai_exploit_triage=ai_exploit_triage,
        ai_auto_analyze=ai_auto_analyze,
        ai_allow_additional_requests=ai_allow_additional_requests,
        ai_cloudflare_assist=ai_cloudflare_assist,
        ai_semgrep_enabled=ai_semgrep_enabled,
        ai_max_requests=_clamp_int(int(ai_max_requests or 5), 1, 20),
        ai_timeout=_clamp_int(int(ai_timeout or 60), 5, 600),
    )
    # Both keys are write-only: an empty submitted value keeps the stored key.
    # Clearing them uses the dedicated DELETE endpoints.
    if (nvd_api_key or "").strip():
        update_kwargs["nvd_api_key"] = nvd_api_key.strip()
    if ai_key_clean:
        update_kwargs["ai_api_key"] = ai_key_clean

    success = update_user_settings(
        user_id=current_user['id'],
        **update_kwargs,
    )

    if success:
        return {"message": "Settings updated successfully"}
    else:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to update settings"
        )


@router.delete("/nvd-key")
async def clear_nvd_api_key(
    current_user: dict = Depends(get_current_user)
):
    success = update_user_settings(
        user_id=current_user['id'],
        nvd_api_key=""
    )

    if success:
        return {"message": "NVD API key cleared successfully"}
    else:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to clear NVD API key"
        )


@router.delete("/ai-key")
async def clear_ai_api_key(
    current_user: dict = Depends(get_current_user)
):
    success = update_user_settings(
        user_id=current_user['id'],
        ai_api_key=""
    )

    if success:
        return {"message": "AI API key cleared successfully"}
    else:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to clear AI API key"
        )

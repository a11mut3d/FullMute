import asyncio
import gc
import time
from datetime import datetime
from typing import List, Dict, Any, Optional
from pathlib import Path
import sqlite3
import json

from fullmute.web.database import (
    get_scan, get_scan_targets, get_targets,
    update_scan_status, get_scanner_db_path, get_db_connection,
    update_scan_results, get_scan_results, get_user_settings,
    close_thread_db_connection
)
from fullmute.core.scanner import FullMuteScanner
from fullmute.web.scan_queue import get_scan_queue_manager, ScanStatus
from fullmute.utils.logger import setup_logger
from fullmute.web.config import config

logger = setup_logger()


def get_port_scanner():
    from fullmute.scanner.port_scanner import PortScanner
    return PortScanner


active_scans: Dict[int, Dict[str, Any]] = {}
active_scans_lock = asyncio.Lock()


MAX_RESULTS_IN_MEMORY = 100  
MEMORY_CHECK_INTERVAL = 10  


def get_domain_findings(domain: str) -> Dict[str, Any]:
    scanner_db = get_scanner_db_path()
    try:
        conn = sqlite3.connect(scanner_db)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        
        cursor.execute("SELECT id FROM domains WHERE domain = ?", (domain,))
        domain_row = cursor.fetchone()
        if not domain_row:
            conn.close()
            return {'technologies': [], 'cves': [], 'sensitive_files': []}

        domain_id = domain_row['id']

        
        cursor.execute("SELECT * FROM technologies WHERE domain_id = ?", (domain_id,))
        technologies = [dict(row) for row in cursor.fetchall()]

        
        cursor.execute("""
            SELECT c.*, t.name as tech_name, t.version as tech_version
            FROM cves c
            JOIN technologies t ON c.technology_id = t.id
            WHERE t.domain_id = ?
        """, (domain_id,))
        cves = [dict(row) for row in cursor.fetchall()]

        
        cursor.execute("SELECT * FROM sensitive_files WHERE domain_id = ?", (domain_id,))
        sensitive_files = [dict(row) for row in cursor.fetchall()]

        conn.close()

        return {
            'technologies': technologies,
            'cves': cves,
            'sensitive_files': sensitive_files
        }
    except Exception as e:
        logger.error(f"Error getting findings for {domain}: {e}")
        return {'technologies': [], 'cves': [], 'sensitive_files': []}


async def run_scan(scan_id: int, user_id: int, target_ids: List[int], test_default_credentials: bool = True, search_exploits: bool = False, run_nuclei: Optional[bool] = None, port_scan_enabled: bool = False, port_scan_with_cves: bool = False, port_scan_with_exploits: bool = False, check_cves: bool = True):

    scanner = None
    port_scanner = None
    
    try:
        
        user_settings = get_user_settings(user_id) or {}
        nvd_api_key = user_settings.get('nvd_api_key', '')
        proxy_enabled = user_settings.get('proxy_enabled', False)
        proxy_list = user_settings.get('proxy_list', '')
        try:
            max_concurrent_scans = max(1, int(user_settings.get('max_concurrent_scans', 3)))
        except (TypeError, ValueError):
            logger.warning("Invalid max_concurrent_scans setting; using 3")
            max_concurrent_scans = 3
        if run_nuclei is None:
            run_nuclei = bool(user_settings.get('nuclei_enabled', False))
        
        
        if port_scan_enabled is False:
            port_scan_enabled = user_settings.get('port_scan_enabled', False)
        if port_scan_with_cves is False:
            port_scan_with_cves = user_settings.get('port_scan_with_cves', False)
        if port_scan_with_exploits is False:
            port_scan_with_exploits = user_settings.get('port_scan_with_exploits', False)
        port_scan_with_cves = bool(port_scan_with_cves) and check_cves

        logger.info(
            f"Scan {scan_id}: Starting with user {user_id} settings "
            f"(NVD: {'yes' if nvd_api_key else 'no'}, Proxy: {'on' if proxy_enabled else 'off'}, "
            f"Test Creds: {test_default_credentials}, Port Scan: {port_scan_enabled}, "
            f"CVE lookup: {check_cves})"
        )

        
        async with active_scans_lock:
            active_scans[scan_id] = {
                'status': 'running',
                'progress': 0,
                'total': len(target_ids),
                'completed': 0,
                'current_target': '',
                'findings': {
                    'technologies': 0,
                    'cves': 0,
                    'sensitive_files': 0,
                    'cameras': 0,
                    'default_credentials': 0,
                    'open_ports': 0
                },
                'started_at': datetime.now().isoformat(),
                'results': [],
                'user_id': user_id
            }

        
        update_scan_status(scan_id, 'running', progress=0)

        
        scan_targets = get_scan_targets(scan_id)
        domains = [t['domain'] for t in scan_targets]
        del scan_targets

        if not domains:
            update_scan_status(scan_id, 'completed', progress=100)
            async with active_scans_lock:
                if scan_id in active_scans:
                    active_scans[scan_id]['status'] = 'completed'
            
            queue_manager = get_scan_queue_manager()
            queue_manager.complete_scan(scan_id, user_id, ScanStatus.COMPLETED)
            cleanup_completed_scan(scan_id)
            return

        
        proxies = []
        if proxy_enabled and proxy_list:
            proxies = [p.strip() for p in proxy_list.split('\n') if p.strip()]

        
        scanner_db = get_scanner_db_path()

        
        from fullmute.db.engine import init_db
        try:
            init_db(scanner_db)
            logger.info(f"Scanner database initialized at {scanner_db}")
        except Exception as e:
            logger.error(f"Failed to initialize scanner database: {e}")

        scanner_config = {
            'max_concurrent': max_concurrent_scans,  
            'timeout': 15,
            'tech_detection_timeout': 15,
            'tech_detection_max_html': 2_000_000,
            'proxy_enabled': proxy_enabled and len(proxies) > 0,
            'proxy_file': None,  
            'proxies': proxies,  
            'min_delay': 0.5,
            'max_delay': 1.5,
            'nvd_api_key': nvd_api_key if nvd_api_key else None,
            'test_default_credentials': test_default_credentials,  
            'search_exploits': search_exploits,
            'check_cves': check_cves,
            'max_scans_before_cleanup': 20  
        }

        scanner = FullMuteScanner(
            db_path=scanner_db,
            config=scanner_config
        )

        total = len(domains)
        completed = 0
        start_time = time.time()

        
        # Determine per-domain timeout based on scanner config (allow longer than default web wrapper)
        # Increase default per-domain timeout to handle slow sites (120s)
        per_domain_timeout = max(120.0, scanner.config.get('timeout', 15) * 8)
        logger.info(f"Per-domain scan timeout set to {per_domain_timeout}s for scan {scan_id}")

        semaphore = asyncio.Semaphore(max_concurrent_scans)
        consecutive_failures = 0
        max_consecutive_failures = max_concurrent_scans * 3

        async def scan_domain_wrapper(domain):
            nonlocal completed, consecutive_failures
            
            async with semaphore:
                try:
                    
                    scan_data = get_scan(scan_id)
                    if scan_data and scan_data.get('status') == 'cancelled':
                        logger.info(
                            f"Scan {scan_id} is {scan_data['status']}; stopping before "
                            f"the next target"
                        )
                        return None

                    async with active_scans_lock:
                        active_scans[scan_id]['current_target'] = domain

                    
                    result = await asyncio.wait_for(
                        scanner.scan_domain(domain),
                        timeout=per_domain_timeout
                    )
                    
                    
                    consecutive_failures = 0
                    
                    completed += 1
                    progress = int((completed / total) * 100)

                    
                    update_scan_status(scan_id, 'running', progress=progress)

                    async with active_scans_lock:
                        active_scans[scan_id]['progress'] = progress
                        active_scans[scan_id]['completed'] = completed
                        active_scans[scan_id]['current_target'] = domain

                    
                    techs = result.get('technologies', {}) or {}
                    cves = result.get('cves', {}) or {}
                    files = result.get('sensitive_files', []) or []
                    cameras = result.get('cameras', []) or []
                    default_creds = list(result.get('default_credentials', []) or [])

                    
                    tech_list = []
                    if isinstance(techs, dict):
                        for tech_type, tech_items in techs.items():
                            if str(tech_type).startswith('_'):
                                continue
                            if isinstance(tech_items, list):
                                for tech in tech_items:
                                    tech_list.append({'name': tech, 'category': tech_type, 'version': ''})
                            elif isinstance(tech_items, dict):
                                for tech_name, tech_version in tech_items.items():
                                    tech_list.append({'name': tech_name, 'category': tech_type, 'version': tech_version})
                    elif isinstance(techs, list):
                        tech_list = [{'name': t, 'category': 'unknown', 'version': ''} for t in techs]

                    
                    cve_list = []
                    if isinstance(cves, dict):
                        for tech_name, cve_items in cves.items():
                            if isinstance(cve_items, list):
                                for cve in cve_items:
                                    if isinstance(cve, dict):
                                        cve_list.append({
                                            'cve_id': cve.get('id', ''),
                                            'severity': cve.get('cvss', {}).get('severity', ''),
                                            'cvss_score': cve.get('cvss', {}).get('score', ''),
                                            'description': cve.get('description', ''),
                                            'tech_name': tech_name.split(' (')[0] if ' (' in tech_name else tech_name,
                                            'tech_version': (
                                                tech_name.rsplit(' (', 1)[1][:-1]
                                                if ' (' in tech_name and tech_name.endswith(')')
                                                else ''
                                            ),
                                            'applicability': cve.get('applicability', ''),
                                            'version_range_confirmed': cve.get(
                                                'version_range_confirmed', False
                                            ),
                                        })
                    elif isinstance(cves, list):
                        cve_list = cves

                    tech_count = len(tech_list)
                    cve_count = len(cve_list)

                    
                    exploit_results = result.get('exploits', {}) or {}
                    if not isinstance(exploit_results, dict):
                        exploit_results = {}

                    nuclei_results = []
                    if run_nuclei and cve_list:
                        from fullmute.utils.nuclei import NucleiRunner
                        cve_ids = [c['cve_id'] for c in cve_list if c.get('cve_id')]
                        nuclei_results = await NucleiRunner(
                            binary=config.nuclei_binary,
                            templates_path=config.nuclei_templates_path,
                            timeout=config.nuclei_timeout,
                            cache_db_path=scanner_db,
                        ).run_for_cves(result.get('final_url', domain), cve_ids)

                    
                    port_scan_results = []
                    if port_scan_enabled:
                        try:
                            PortScanner = get_port_scanner()
                            port_scanner_instance = PortScanner(timeout=5.0, max_concurrent=10)

                            logger.info(f"Port scanning {domain}...")
                            port_results = await port_scanner_instance.scan_with_cves(
                                domain,
                                nvd_api_key=nvd_api_key if port_scan_with_cves else None,
                                search_exploits=port_scan_with_exploits,
                                test_default_credentials=test_default_credentials,
                                resolve_domain=True,
                                cache_db_path=scanner_db,
                                check_cves=port_scan_with_cves,
                            )

                            port_scan_results = []
                            for r in port_results:
                                logger.debug(f"Port {r.port}: state={r.state}, service={r.service}")

                                if r.state == 'open':
                                    port_creds = list(
                                        getattr(r, 'default_credentials', []) or []
                                    )
                                    port_scan_results.append({
                                        'port': r.port,
                                        'service': r.service if r.service else 'unknown',
                                        'version': r.version if r.version and r.version != 'undefined' else '',
                                        'banner': r.banner if r.banner and r.banner != 'undefined' else '',
                                        'ssl': r.ssl or False,
                                        'product': r.product if r.product and r.product != 'undefined' else '',
                                        'protocol': r.protocol if r.protocol else 'tcp',
                                        'cves': r.cves if port_scan_with_cves and r.cves else [],
                                        'exploits': r.exploits if port_scan_with_exploits and r.exploits else [],
                                        'default_credentials': port_creds,
                                    })
                                    if port_creds:
                                        existing_keys = {
                                            (
                                                cred.get('login_url') or cred.get('url'),
                                                cred.get('username'),
                                                cred.get('password'),
                                            )
                                            for cred in default_creds
                                            if isinstance(cred, dict)
                                        }
                                        new_port_creds = []
                                        for cred in port_creds:
                                            if not isinstance(cred, dict):
                                                continue
                                            key = (
                                                cred.get('login_url') or cred.get('url'),
                                                cred.get('username'),
                                                cred.get('password'),
                                            )
                                            if key not in existing_keys:
                                                default_creds.append(cred)
                                                new_port_creds.append(cred)
                                                existing_keys.add(key)
                                        domain_id = scanner.db.get_domain_id(domain)
                                        if domain_id:
                                            for cred in new_port_creds:
                                                try:
                                                    scanner.db.add_default_credential({
                                                        **cred,
                                                        'domain_id': domain_id,
                                                        'login_url': (
                                                            cred.get('login_url')
                                                            or cred.get('url', '')
                                                        ),
                                                        'detection_reason': (
                                                            cred.get('detection_reason')
                                                            or cred.get('reason', '')
                                                        ),
                                                    })
                                                except Exception as cred_err:
                                                    logger.error(
                                                        f"Failed to save port credential "
                                                        f"for {domain}: {cred_err}"
                                                    )

                            logger.info(f"Port scan found {len(port_scan_results)} open ports on {domain}")

                        except Exception as e:
                            error_msg = str(e)
                            if 'SSH' in error_msg or 'paramiko' in error_msg.lower():
                                logger.warning(f"SSH error during port scan for {domain}: {error_msg} (ignored)")
                            else:
                                logger.error(f"Port scan error for {domain}: {e}")
                            port_scan_results = []

                    
                    async with active_scans_lock:
                        active_scans[scan_id]['findings']['technologies'] += tech_count
                        active_scans[scan_id]['findings']['cves'] += cve_count
                        active_scans[scan_id]['findings']['sensitive_files'] += len(files)
                        active_scans[scan_id]['findings']['cameras'] += len(cameras)
                        active_scans[scan_id]['findings']['default_credentials'] += len(default_creds)
                        active_scans[scan_id]['findings']['open_ports'] += len(port_scan_results) if port_scan_results else 0

                        # Attach exploits to individual CVE entries so UI can render them per-CVE
                        if exploit_results and isinstance(cve_list, list):
                            for c in cve_list:
                                cid = c.get('cve_id') or c.get('id')
                                if cid and cid in exploit_results:
                                    c['exploits'] = exploit_results[cid]

                        result_data = {
                            'domain': domain,
                            'technologies_count': tech_count,
                            'cves_count': cve_count,
                            'sensitive_files_count': len(files),
                            'cameras_count': len(cameras),
                            'default_credentials_count': len(default_creds),
                            'exploits_count': sum(len(exps) for exps in exploit_results.values()) if exploit_results else 0,
                            'port_scan_count': len(port_scan_results) if port_scan_results else 0,
                            'status': 'completed' if not result.get('error') else 'failed',
                            'technologies': tech_list,
                            'cves': cve_list,
                            'sensitive_files': files,
                            'default_credentials': default_creds,
                            'exploits': exploit_results,
                            'nuclei': nuclei_results,
                            'open_ports': port_scan_results
                        }

                        if len(active_scans[scan_id]['results']) >= MAX_RESULTS_IN_MEMORY:
                            active_scans[scan_id]['results'].pop(0)

                        active_scans[scan_id]['results'].append(result_data)

                    logger.info(f"Scan {scan_id}: Scanned {domain} - Progress: {progress}% ({completed}/{total})")
                    
                    return result_data

                except asyncio.TimeoutError:
                    consecutive_failures += 1
                    completed += 1
                    logger.warning(f"Scan {scan_id}: Timeout scanning {domain} (failures: {consecutive_failures})")
                    
                    if consecutive_failures >= max_consecutive_failures:
                        logger.error(f"Too many consecutive failures ({consecutive_failures}), stopping scan")
                    
                    return None
                    
                except Exception as e:
                    consecutive_failures += 1
                    completed += 1
                    logger.error(f"Scan {scan_id}: Error scanning {domain}: {e}")
                    
                    if consecutive_failures >= max_consecutive_failures:
                        logger.error(f"Too many consecutive failures ({consecutive_failures}), stopping scan")
                    
                    return None

        
        batch_size = max_concurrent_scans * 2
        for i in range(0, len(domains), batch_size):
            batch = domains[i:i + batch_size]
            batch_results = await asyncio.gather(
                *(scan_domain_wrapper(domain) for domain in batch),
                return_exceptions=True,
            )
            
            for result in batch_results:
                if isinstance(result, Exception):
                    logger.error(f"Task failed with exception: {result}")
                elif result is not None:
                    pass  
            
            
            if (i + len(batch)) % MEMORY_CHECK_INTERVAL == 0:
                elapsed = time.time() - start_time
                logger.info(f"Scan {scan_id}: Progress check - {completed}/{total} domains, {elapsed:.1f}s elapsed")
                gc.collect()

        
        scan_data = get_scan(scan_id)
        logger.info(f"Scan {scan_id}: Determining final status. Database status: {scan_data.get('status') if scan_data else 'None'}")

        async with active_scans_lock:
            scan_status = scan_data.get('status') if scan_data else None
            if scan_status == 'cancelled':
                final_status = ScanStatus.CANCELLED
                active_scans[scan_id]['status'] = 'cancelled'
            elif scan_status == 'failed':
                final_status = ScanStatus.FAILED
                active_scans[scan_id]['status'] = 'failed'
            else:
                final_status = ScanStatus.COMPLETED
                active_scans[scan_id]['status'] = 'completed'
                update_scan_status(scan_id, 'completed', progress=100)

            active_scans[scan_id]['completed_at'] = datetime.now().isoformat()
            
            
            results = list(active_scans[scan_id].get('results', []))

        logger.info(f"Scan {scan_id}: Final status={final_status}, results count={len(results)}")

        
        update_scan_results(scan_id, results)
        logger.info(f"Results saved for scan {scan_id}")

        
        queue_manager = get_scan_queue_manager()
        queue_manager.complete_scan(scan_id, user_id, final_status)
        cleanup_completed_scan(scan_id)

        if final_status == ScanStatus.COMPLETED:
            try:
                from fullmute.web.ai_service import maybe_run_auto_analysis
                await maybe_run_auto_analysis(scan_id, user_id)
            except Exception as ai_exc:
                logger.warning(f"Scan {scan_id}: automatic AI analysis skipped: {ai_exc}")

        logger.info(f"Scan {scan_id} completed successfully in {time.time() - start_time:.1f}s")

    except Exception as e:
        logger.error(f"Scan {scan_id} failed: {e}")
        update_scan_status(scan_id, 'failed')
        async with active_scans_lock:
            if scan_id in active_scans:
                active_scans[scan_id]['status'] = 'failed'

        
        queue_manager = get_scan_queue_manager()
        queue_manager.complete_scan(scan_id, user_id, ScanStatus.FAILED)
        cleanup_completed_scan(scan_id)
    finally:
        
        try:
            if scanner:
                await scanner.close()
            
            close_thread_db_connection()
            
            gc.collect()
            logger.debug(f"Scan {scan_id}: Resources cleaned up")
        except Exception as e:
            logger.debug(f"Error during cleanup: {e}")


def run_scan_sync(scan_id: int, user_id: int, target_ids: List[int], test_default_credentials: bool = True, search_exploits: bool = False, run_nuclei: Optional[bool] = None, port_scan_enabled: bool = False, port_scan_with_cves: bool = False, port_scan_with_exploits: bool = False, check_cves: bool = True):
    try:
        asyncio.run(run_scan(
            scan_id, 
            user_id, 
            target_ids, 
            test_default_credentials, 
            search_exploits,
            run_nuclei,
            port_scan_enabled,
            port_scan_with_cves,
            port_scan_with_exploits,
            check_cves
        ))
    except Exception as e:
        logger.error(f"Scan {scan_id} failed: {e}")
        if scan_id in active_scans:
            active_scans[scan_id]['status'] = 'failed'
        try:
            get_scan_queue_manager().complete_scan(
                scan_id,
                user_id,
                ScanStatus.FAILED,
            )
        except Exception:
            logger.exception("Could not release queue slot for scan %s", scan_id)
        cleanup_completed_scan(scan_id)


def get_scan_progress(scan_id: int) -> Dict[str, Any]:
    return active_scans.get(scan_id, {})


def cleanup_completed_scan(scan_id: int):
    if scan_id in active_scans:
        del active_scans[scan_id]

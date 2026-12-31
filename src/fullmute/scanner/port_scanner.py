import asyncio
import socket
import ssl
import re
import logging
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, asdict, field
from fullmute.utils.logger import setup_logger
from fullmute.utils.cve_checker import CVEChecker
from fullmute.utils.searchsploit import search_sploit_batch
from fullmute.scanner.ssh_creds_checker import test_ssh_credentials

logger = setup_logger()


logging.getLogger('paramiko').setLevel(logging.CRITICAL)
logging.getLogger('paramiko.transport').setLevel(logging.CRITICAL)


async def resolve_hostname_to_ip(hostname: str, timeout: float = 5.0) -> Optional[str]:
    import ipaddress
    
    
    try:
        ipaddress.ip_address(hostname)
        logger.debug(f"Host is already an IP: {hostname}")
        return hostname
    except ValueError:
        pass
    
    
    try:
        logger.info(f"Resolving hostname {hostname} to IP...")
        addr_info = await asyncio.get_event_loop().run_in_executor(
            None,
            lambda: socket.getaddrinfo(
                hostname,
                None,
                socket.AF_INET,  
                socket.SOCK_STREAM
            )
        )
        
        if addr_info:
            
            ip = addr_info[0][4][0]
            logger.info(f"Resolved {hostname} -> {ip}")
            return ip
        else:
            logger.warning(f"No DNS records found for {hostname}")
            return None
            
    except socket.gaierror as e:
        logger.error(f"DNS resolution failed for {hostname}: {e}")
        return None
    except Exception as e:
        logger.error(f"Error resolving hostname {hostname}: {e}")
        return None


def resolve_hostname_sync(hostname: str, timeout: float = 5.0) -> Optional[str]:
    import ipaddress
    
    
    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        pass
    
    try:
        socket.setdefaulttimeout(timeout)
        ip = socket.gethostbyname(hostname)
        logger.info(f"Resolved {hostname} -> {ip}")
        return ip
    except socket.gaierror as e:
        logger.error(f"DNS resolution failed for {hostname}: {e}")
        return None
    except Exception as e:
        logger.error(f"Error resolving hostname {hostname}: {e}")
        return None



TOP_20_PORTS = [
    21,    
    22,    
    23,    
    25,    
    53,    
    80,    
    110,   
    139,   
    143,   
    443,   
    445,   
    993,   
    995,   
    1433,  
    1521,  
    3306,  
    3389,  
    5432,  
    5900,  
    8080,  
]


PORT_SERVICE_MAP = {
    21: 'ftp',
    22: 'ssh',
    23: 'telnet',
    25: 'smtp',
    53: 'dns',
    80: 'http',
    110: 'pop3',
    139: 'netbios-ssn',
    143: 'imap',
    443: 'https',
    445: 'smb',
    993: 'imaps',
    995: 'pop3s',
    1433: 'mssql',
    1521: 'oracle',
    3306: 'mysql',
    3389: 'rdp',
    5432: 'postgresql',
    5900: 'vnc',
    8080: 'http-proxy',
}


SERVICE_PATTERNS = {
    'ftp': [
        rb'vsftpd[ _/-]?(\d+(?:\.\d+)+)',
        rb'proftpd[ _/-]?(\d+(?:\.\d+)+)',
        rb'pure-ftpd[ _/-]?(\d+(?:\.\d+)+)',
        rb'filezilla(?: server)?[ _/-]?(\d+(?:\.\d+)+)',
    ],
    'ssh': [
        rb'openssh[_/-]?(\d+(?:\.\d+)+(?:p\d+)?)',
        rb'dropbear[_/-]?(\d+(?:\.\d+)+)',
        rb'libssh[_/-]?(\d+(?:\.\d+)+)',
    ],
    'smtp': [
        rb'exim[ _/-]?(\d+(?:\.\d+)+)',
        rb'sendmail[ _/-]?(\d+(?:\.\d+)+)',
        rb'opensmtpd[ _/-]?(\d+(?:\.\d+)+(?:p\d+)?)',
    ],
    'http': [
        rb'server:\s*(?:nginx|apache|openresty)[/ _-]?v?(\d+(?:\.\d+)+)',
        rb'x-powered-by:\s*php[/ _-]?v?(\d+(?:\.\d+)+)',
    ],
    'https': [
        rb'server:\s*(?:nginx|apache|openresty)[/ _-]?v?(\d+(?:\.\d+)+)',
        rb'x-powered-by:\s*php[/ _-]?v?(\d+(?:\.\d+)+)',
    ],
    'http-proxy': [
        rb'server:\s*(?:nginx|apache|openresty)[/ _-]?v?(\d+(?:\.\d+)+)',
        rb'x-powered-by:\s*php[/ _-]?v?(\d+(?:\.\d+)+)',
    ],
    'mysql': [
        rb'mysql[ _/-]?(\d+(?:\.\d+)+)',
        rb'mariadb[ _/-]?(\d+(?:\.\d+)+)',
    ],
    'postgresql': [
        rb'postgresql[ _/-]?(?:version[ _-]?)?(\d+(?:\.\d+)+)',
    ],
    'mssql': [
        rb'(?:microsoft[ _-]+)?sql[ _-]+server[ _/-]?(\d+(?:\.\d+)+)',
    ],
    'smb': [
        rb'samba[ _/-]?(\d+(?:\.\d+)+)',
    ],
    'rdp': [],
    'vnc': [
        rb'RFB\s+(\d+\.\d+)',
    ],
    'telnet': [],
    'dns': [],
    'pop3': [],
    'imap': [],
}


@dataclass
class PortScanResult:
    port: int
    protocol: str  
    state: str  
    service: str
    version: str
    banner: str
    ssl: bool
    product: str
    cves: List[Dict]
    exploits: List[Dict]
    default_credentials: List[Dict] = field(default_factory=list)


class PortScanner:

    def __init__(self, timeout: float = 5.0, max_concurrent: int = 20):
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self._semaphore = asyncio.Semaphore(max_concurrent)
        
    async def scan_port(
        self, 
        host: str, 
        port: int,
        grab_banner: bool = True,
        check_ssl: bool = True
    ) -> PortScanResult:
        async with self._semaphore:
            result = PortScanResult(
                port=port,
                protocol='tcp',
                state='closed',
                service=PORT_SERVICE_MAP.get(port, 'unknown'),
                version='',
                banner='',
                ssl=False,
                product='',
                cves=[],
                exploits=[]
            )
            
            try:
                
                is_open, ssl_detected = await self._check_port(
                    host, port, check_ssl
                )
                
                if not is_open:
                    result.state = 'closed'
                    return result
                
                result.state = 'open'
                result.ssl = ssl_detected
                
                
                if grab_banner:
                    banner, service_info = await self._grab_banner(
                        host, port, ssl_detected, result.service
                    )
                    result.banner = banner
                    result.version = service_info.get('version', '')
                    result.product = service_info.get('product', '')
                    
                    
                    if service_info.get('service'):
                        result.service = service_info['service']
                
            except asyncio.TimeoutError:
                result.state = 'filtered'
                logger.debug(f"Port {host}:{port} filtered (timeout)")
            except ConnectionRefusedError:
                result.state = 'closed'
            except Exception as e:
                result.state = 'filtered'
                logger.debug(f"Port {host}:{port} error: {e}")
            
            return result
    
    async def _check_port(
        self,
        host: str,
        port: int,
        check_ssl: bool = True
    ) -> Tuple[bool, bool]:
        reader = None
        writer = None
        
        
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.timeout
            )
            
            
            
            socket_info = writer.get_extra_info('socket')
            if socket_info is None:
                
                writer.close()
                try:
                    await writer.wait_closed()
                except:
                    pass
                return False, False
            
            
            writer.close()
            try:
                await writer.wait_closed()
            except:
                pass

            
            ssl_detected = False
            if check_ssl and port in [443, 993, 995, 465, 587]:
                ssl_detected = await self._detect_ssl(host, port)

            return True, ssl_detected

        except asyncio.TimeoutError:
            return False, False
        except ConnectionRefusedError:
            return False, False
        except OSError as e:
            
            logger.debug(f"OS error checking {host}:{port}: {e}")
            return False, False
        except Exception as e:
            logger.debug(f"Unexpected error checking {host}:{port}: {e}")
            return False, False
        finally:
            
            if writer:
                try:
                    writer.close()
                    await writer.wait_closed()
                except:
                    pass
    
    async def _detect_ssl(self, host: str, port: int) -> bool:
        try:
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
            
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host, 
                    port,
                    ssl=ssl_context
                ),
                timeout=self.timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except Exception:
            return False
    
    async def _grab_banner(
        self,
        host: str,
        port: int,
        ssl_enabled: bool,
        service: str
    ) -> Tuple[str, Dict[str, str]]:
        banner = ''
        service_info = {'service': service, 'version': '', 'product': ''}
        
        try:
            if ssl_enabled:
                ssl_context = ssl.create_default_context()
                ssl_context.check_hostname = False
                ssl_context.verify_mode = ssl.CERT_NONE
                
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        host,
                        port,
                        ssl=ssl_context
                    ),
                    timeout=self.timeout
                )
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port),
                    timeout=self.timeout
                )
            
            
            if service in ['http', 'https', 'http-proxy']:
                
                request = (
                    f"GET / HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    f"User-Agent: Mozilla/5.0\r\n"
                    f"Accept: */*\r\n"
                    f"Connection: close\r\n"
                    f"\r\n"
                ).encode()
                writer.write(request)
                
            elif service == 'ftp':
                
                pass
                
            elif service == 'ssh':
                
                pass
                
            elif service == 'smtp':
                request = b"EHLO test\r\n"
                writer.write(request)
                
            elif service == 'pop3':
                request = b"CAPA\r\n"
                writer.write(request)
                
            elif service == 'imap':
                request = b"a CAPABILITY\r\n"
                writer.write(request)
            
            
            try:
                response = await asyncio.wait_for(
                    reader.read(4096),
                    timeout=self.timeout / 2
                )
                
                if response:
                    
                    try:
                        banner = response.decode('utf-8', errors='ignore')
                    except:
                        banner = response.decode('latin-1', errors='ignore')
                    
                    
                    banner = banner.replace('\r\n', '\n').strip()
                    banner = banner[:500]  
                    
                    
                    service_info = self._parse_banner(service, response)
                    
            except asyncio.TimeoutError:
                pass
            
            writer.close()
            try:
                await writer.wait_closed()
            except:
                pass
                
        except asyncio.TimeoutError:
            pass
        except Exception as e:
            logger.debug(f"Banner grab error for {host}:{port}: {e}")
        
        return banner, service_info
    
    VERSION_RE = re.compile(
        r'\d+(?:\.\d+)+(?:[A-Za-z0-9.+~_-]*)?'
    )

    @classmethod
    def _clean_banner_version(cls, value: Any) -> str:
        if isinstance(value, bytes):
            value = value.decode('utf-8', errors='ignore')
        if value is None:
            return ''
        text = str(value).strip()
        if not text:
            return ''
        match = cls.VERSION_RE.search(text)
        if not match:
            return ''
        version = match.group(0).strip('.-_')
        if not re.fullmatch(
            r'\d+(?:\.\d+)+(?:[A-Za-z0-9.+~_-]*)?', version
        ):
            return ''
        return version

    @staticmethod
    def _match_known_product(text: str, definitions) -> tuple:
        fallback = None
        for product, pattern in definitions:
            match = re.search(pattern, text, re.IGNORECASE)
            if not match:
                continue
            version = ''
            if match.groups():
                version = PortScanner._clean_banner_version(match.group(1))
            if version:
                return product, version
            if fallback is None:
                fallback = (product, '')
        return fallback if fallback else ('', '')

    def _parse_ssh_banner(self, text: str) -> Dict[str, str]:
        result = {'service': 'ssh', 'version': '', 'product': ''}
        match = re.search(r'SSH-\d+(?:\.\d+)?-([^\s\r\n]+)', text, re.IGNORECASE)
        if not match:
            result['product'] = 'ssh'
            return result
        server = match.group(1).strip()
        known = (
            ('openssh', r'\bopenssh(?:[_-]?for[_-]?windows)?[_/-]?\s*v?(\d+(?:\.\d+)*(?:p\d+)?)'),
            ('dropbear', r'\bdropbear(?:[_-]?ssh)?[_/-]?\s*v?(\d+(?:\.\d+)+(?:[A-Za-z0-9.-]*)?)'),
            ('libssh', r'\blibssh[_/-]?\s*v?(\d+(?:\.\d+)+(?:[A-Za-z0-9.-]*)?)'),
            ('sun_ssh', r'\bsun[_-]?ssh[_/-]?\s*v?(\d+(?:\.\d+)+)?'),
        )
        product, version = self._match_known_product(server, known)
        if product:
            result['product'] = product
            result['version'] = version
            return result

        generic = re.match(
            r'^([A-Za-z][A-Za-z0-9_.]*?)[_-]?v?(\d+(?:\.\d+)+(?:[A-Za-z]\d+)?)$',
            server,
        )
        if generic:
            result['product'] = re.sub(
                r'[^a-z0-9]+', '-', generic.group(1).lower()
            ).strip('-')
            result['version'] = self._clean_banner_version(generic.group(2))
            return result

        result['product'] = 'ssh'
        return result

    @staticmethod
    def _extract_http_headers(text: str) -> Dict[str, str]:
        headers: Dict[str, str] = {}
        for line in (text or '').splitlines():
            if not line.strip():
                if headers:
                    break
                continue
            if line.lstrip().upper().startswith('HTTP/'):
                continue
            match = re.match(r'^\s*([A-Za-z0-9-]+)\s*:\s*(.*?)\s*$', line)
            if not match:
                continue
            name = match.group(1).casefold()
            value = match.group(2).strip()
            if name in headers and value:
                headers[name] = f"{headers[name]}, {value}"
            elif value:
                headers[name] = value
        return headers

    def _parse_http_banner(self, text: str, service: str) -> Dict[str, str]:
        result = {'service': service, 'version': '', 'product': ''}
        headers = self._extract_http_headers(text)
        server_value = headers.get('server', '')
        powered_value = headers.get('x-powered-by', '')

        server_products = (
            ('openresty', r'\bopenresty\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('nginx', r'\bnginx\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('tomcat', r'\bapache-coyote\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('microsoft-iis', r'\bmicrosoft-iis\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('litespeed', r'\blitespeed\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('caddy', r'\bcaddy\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('gunicorn', r'\bgunicorn\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('werkzeug', r'\bwerkzeug\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('uvicorn', r'\buvicorn\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('jetty', r'\bjetty\b(?:\(([0-9]+(?:\.[0-9]+)+)[^)]*\))?'),
            ('tomcat', r'\btomcat\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('apache', r'\bapache\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('lighttpd', r'\blighttpd\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('traefik', r'\btraefik\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('haproxy', r'\bhaproxy\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('varnish', r'\bvarnish\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('envoy', r'\benvoy\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('kestrel', r'\bkestrel\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('cowboy', r'\bcowboy\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('cloudflare', r'\bcloudflare\b'),
        )
        powered_products = (
            ('php', r'\bphp\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('asp.net', r'\basp\.net\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('express', r'\bexpress\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('node.js', r'\bnode(?:\.js)?\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('django', r'\bdjango\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
            ('servlet', r'\bservlet\b(?:[/\s_-]*v?(\d+(?:\.\d+)+))?'),
        )

        fallback = ('', '')
        for value, definitions in (
            (server_value, server_products),
            (powered_value, powered_products),
        ):
            if not value:
                continue
            product, version = self._match_known_product(value, definitions)
            if product and version:
                result['product'] = product
                result['version'] = version
                return result
            if product and not fallback[0]:
                fallback = (product, version)

        if fallback[0]:
            result['product'] = fallback[0]
            result['version'] = fallback[1]
        return result

    def _parse_mysql_banner(
        self, banner_bytes: bytes, text: str
    ) -> Dict[str, str]:
        result = {'service': 'mysql', 'version': '', 'product': ''}
        server_version = ''
        version_offset = None
        if len(banner_bytes) >= 5 and banner_bytes[4] == 0x0A:
            version_offset = 5
        elif banner_bytes and banner_bytes[0] == 0x0A:
            # Tolerate callers that pass the payload without the 3-byte
            # packet length prefix.
            version_offset = 1
        if version_offset is not None:
            raw_version = banner_bytes[version_offset:].split(b'\x00', 1)[0]
            server_version = raw_version.decode('latin-1', errors='ignore').strip()
        combined = f"{server_version}\n{text}"

        maria_match = re.search(
            r'(?:(?:5\.5\.5)[-])?(\d+\.\d+\.\d+(?:[.-][A-Za-z0-9+~]+)*)-MariaDB',
            combined,
            re.IGNORECASE,
        )
        if maria_match:
            result['product'] = 'mariadb'
            result['version'] = self._clean_banner_version(maria_match.group(1))
            return result
        maria_literal = re.search(
            r'MariaDB[/\s_-]*v?(\d+\.\d+(?:\.\d+)*)',
            combined,
            re.IGNORECASE,
        )
        if maria_literal:
            result['product'] = 'mariadb'
            result['version'] = self._clean_banner_version(maria_literal.group(1))
            return result
        if 'mariadb' in combined.casefold():
            result['product'] = 'mariadb'
            return result

        mysql_literal = re.search(
            r'MySQL[/\s_-]*v?(\d+\.\d+(?:\.\d+)*)',
            combined,
            re.IGNORECASE,
        )
        if mysql_literal:
            result['product'] = 'mysql'
            result['version'] = self._clean_banner_version(mysql_literal.group(1))
            return result

        if server_version:
            version_match = re.search(r'\d+\.\d+(?:\.\d+)*', server_version)
            if version_match:
                result['product'] = 'mysql'
                result['version'] = self._clean_banner_version(version_match.group(0))
                return result

        if 'mysql' in combined.casefold():
            result['product'] = 'mysql'
        return result

    def _parse_ftp_banner(self, text: str) -> Dict[str, str]:
        result = {'service': 'ftp', 'version': '', 'product': ''}
        products = (
            ('vsftpd', r'\bvsftpd\b(?:[ _/-]*v?(\d+(?:\.\d+)+))?'),
            ('proftpd', r'\bproftpd\b(?:[ _/-]*v?(\d+(?:\.\d+)+))?'),
            ('pure-ftpd', r'\bpure-ftpd\b(?:[ _/-]*v?(\d+(?:\.\d+)+))?'),
            ('filezilla', r'\bfilezilla\b(?:[ _-]+server)?(?:[ _/-]*v?(\d+(?:\.\d+)+))?'),
            ('microsoft-ftp', r'\bmicrosoft ftp service\b(?:[ _/-]*v?(\d+(?:\.\d+)+))?'),
        )
        product, version = self._match_known_product(text, products)
        if product:
            result['product'] = product
            result['version'] = version
        return result

    def _parse_smtp_banner(self, text: str) -> Dict[str, str]:
        result = {'service': 'smtp', 'version': '', 'product': ''}
        products = (
            ('exim', r'\bexim\b(?:[ _/-]*v?(\d+(?:\.\d+)+))?'),
            ('sendmail', r'\bsendmail\b(?:[ _/-]*v?(\d+(?:\.\d+)+))?'),
            ('opensmtpd', r'\bopensmtpd\b(?:[ _/-]*v?(\d+(?:\.\d+)+(?:p\d+)?))?'),
            ('postfix', r'\bpostfix\b(?:[ _/-]*v?(\d+(?:\.\d+)+))?'),
            ('microsoft-smtp', r'\bmicrosoft\b[^\r\n]*\bsmtp\b'),
            ('exchange', r'\bmicrosoft exchange\b'),
        )
        product, version = self._match_known_product(text, products)
        if product:
            result['product'] = product
            result['version'] = version
        return result

    def _parse_banner(
        self,
        service: str,
        banner_bytes: bytes
    ) -> Dict[str, str]:
        banner_text = banner_bytes.decode('utf-8', errors='ignore')

        if service == 'ssh':
            return self._parse_ssh_banner(banner_text)

        if service in {'http', 'https', 'http-proxy'}:
            return self._parse_http_banner(banner_text, service)

        if service == 'ftp':
            return self._parse_ftp_banner(banner_text)

        if service == 'smtp':
            return self._parse_smtp_banner(banner_text)

        if service == 'mysql':
            return self._parse_mysql_banner(banner_bytes, banner_text)

        if service == 'postgresql':
            result = {'service': service, 'version': '', 'product': ''}
            match = re.search(
                r'PostgreSQL[ _/-]*(?:version[ _-]*)?(\d+(?:\.\d+)+)',
                banner_text,
                re.IGNORECASE,
            )
            if match:
                result['product'] = 'postgresql'
                result['version'] = self._clean_banner_version(match.group(1))
            elif re.search(r'\bPostgreSQL\b', banner_text, re.IGNORECASE):
                result['product'] = 'postgresql'
            return result

        if service == 'smb':
            result = {'service': service, 'version': '', 'product': ''}
            match = re.search(
                r'\bSamba\b[ _/-]*v?(\d+(?:\.\d+)+)',
                banner_text,
                re.IGNORECASE,
            )
            if match:
                result['product'] = 'samba'
                result['version'] = self._clean_banner_version(match.group(1))
            return result

        if service == 'vnc':
            result = {'service': service, 'version': '', 'product': ''}
            match = re.search(r'RFB\s+(\d+\.\d+)', banner_text, re.IGNORECASE)
            if match:
                result['product'] = 'vnc'
                result['version'] = self._clean_banner_version(match.group(1))
            return result

        result = {'service': service, 'version': '', 'product': ''}
        patterns = SERVICE_PATTERNS.get(service, [])
        for pattern in patterns:
            try:
                match = re.search(pattern, banner_bytes, re.IGNORECASE)
                if not match:
                    continue
                version = self._clean_banner_version(match.group(1))
                if not version:
                    continue
                result['version'] = version
                if service == 'mssql':
                    result['product'] = 'microsoft-sql-server'
                elif service == 'mysql':
                    result['product'] = 'mysql'
                elif service == 'postgresql':
                    result['product'] = 'postgresql'
                logger.debug(f"Detected {service} version: {version}")
                break
            except Exception as e:
                logger.debug(f"Pattern match error: {e}")

        return result

    async def scan_host(
        self,
        host: str,
        ports: List[int] = None,
        grab_banner: bool = True,
        resolve_domain: bool = True
    ) -> List[PortScanResult]:
        
        scan_target = host
        if resolve_domain:
            resolved_ip = await resolve_hostname_to_ip(host)
            if resolved_ip:
                scan_target = resolved_ip
                logger.info(f"Will scan IP {scan_target} for host {host}")
            else:
                logger.warning(f"Could not resolve {host}, using original hostname")

        if ports is None:
            ports = TOP_20_PORTS

        logger.info(f"Scanning {len(ports)} ports on {scan_target} (original: {host})")

        
        tasks = [
            self.scan_port(scan_target, port, grab_banner)
            for port in ports
        ]

        
        results = await asyncio.gather(*tasks, return_exceptions=True)

        
        open_ports = []
        for result in results:
            if isinstance(result, Exception):
                logger.error(f"Port scan error: {result}")
                continue

            if isinstance(result, PortScanResult):
                
                if result.state == 'open':
                    open_ports.append(result)
                    logger.debug(f"Port {result.port}/{result.service} is OPEN")
                else:
                    logger.debug(f"Port {result.port} is {result.state} (closed/filtered)")

        logger.info(f"Found {len(open_ports)} open ports with banners on {scan_target}")
        return open_ports
    
    async def scan_with_cves(
        self,
        host: str,
        ports: List[int] = None,
        nvd_api_key: str = None,
        search_exploits: bool = False,
        test_default_credentials: bool = False,
        resolve_domain: bool = True,
        cache_db_path: str = None,
        check_cves: bool = True,
        cve_cache_ttl: int = 86400,
        negative_cve_cache_ttl: int = 21600,
        exploit_cache_ttl: int = 86400,
        sploitus_enabled: bool = True,
        sploitus_timeout: float = 20.0,
    ) -> List[PortScanResult]:
        
        scan_target = host
        if resolve_domain:
            resolved_ip = await resolve_hostname_to_ip(host)
            if resolved_ip:
                scan_target = resolved_ip
                logger.info(f"Will scan IP {scan_target} for host {host}")
            else:
                logger.warning(f"Could not resolve {host}, using original hostname")

        
        results = await self.scan_host(scan_target, ports, grab_banner=True, resolve_domain=False)

        
        services_to_check = []
        for result in results:
            identity = result.product or result.service
            if identity and result.version:
                services_to_check.append((identity, result.version))

        if not services_to_check:
            
            if test_default_credentials:
                ssh_result = next((r for r in results if r.port == 22 and r.service == 'ssh'), None)
                if ssh_result:
                    logger.info(f"Testing SSH credentials on port 22...")
                    try:
                        ssh_creds = await test_ssh_credentials(
                            scan_target,
                            port=22,
                            test_default_credentials=True,
                            timeout=10,
                            max_attempts=5
                        )
                        if ssh_creds:
                            logger.warning(f"Found {len(ssh_creds)} SSH credential(s)!")
                            
                            ssh_result.default_credentials = ssh_creds
                    except Exception as e:
                        logger.error(f"SSH credential test failed for {scan_target}: {type(e).__name__}: {e}")
                        

            
            return results

        
        cve_results = {}
        if check_cves:
            cve_checker = CVEChecker(
                nvd_api_key=nvd_api_key,
                rate_limit=True,
                cache_db_path=cache_db_path,
                cache_ttl=cve_cache_ttl,
                negative_cache_ttl=negative_cve_cache_ttl,
            )
            try:
                cve_results = await cve_checker.check_cves_batch(services_to_check)
            finally:
                try:
                    await cve_checker.close()
                except Exception:
                    pass

        for result in results:
            identity = result.product or result.service
            service_key = f"{identity} ({result.version})"
            result.cves = cve_results.get(service_key, []) if result.version else []

            
            if search_exploits and result.cves:
                cve_ids = [
                    cve.get('cve_id') or cve.get('id')
                    for cve in result.cves
                    if cve.get('cve_id') or cve.get('id')
                ]
                if cve_ids:
                    loop = asyncio.get_running_loop()
                    exploit_results = await loop.run_in_executor(
                        None,
                        search_sploit_batch,
                        cve_ids,
                        cache_db_path,
                        exploit_cache_ttl,
                        sploitus_enabled,
                        sploitus_timeout,
                    )
                    result.exploits = [
                        {'cve_id': cve_id, 'exploits': exps}
                        for cve_id, exps in exploit_results.items()
                        if exps
                    ]

            
            if test_default_credentials and result.port == 22 and result.service == 'ssh':
                logger.info(f"Testing SSH credentials on port 22...")
                try:
                    ssh_creds = await test_ssh_credentials(
                        scan_target,
                        port=22,
                        test_default_credentials=True,
                        timeout=10,
                        max_attempts=5
                    )
                    if ssh_creds:
                        logger.warning(f"Found {len(ssh_creds)} SSH credential(s)!")
                        result.default_credentials = ssh_creds
                except Exception as e:
                    logger.error(f"SSH credential test failed for {scan_target}: {type(e).__name__}: {e}")
                    

        return results


async def scan_ports(
    host: str,
    ports: List[int] = None,
    timeout: float = 5.0,
    grab_banner: bool = True,
    resolve_domain: bool = True
) -> List[Dict]:
    scanner = PortScanner(timeout=timeout)
    results = await scanner.scan_host(host, ports, grab_banner, resolve_domain)
    return [asdict(r) for r in results]


async def scan_ports_with_cves(
    host: str,
    ports: List[int] = None,
    timeout: float = 5.0,
    nvd_api_key: str = None,
    search_exploits: bool = False,
    resolve_domain: bool = True,
    cache_db_path: str = None,
    sploitus_enabled: bool = True,
    sploitus_timeout: float = 20.0,
) -> List[Dict]:

    scanner = PortScanner(timeout=timeout)
    results = await scanner.scan_with_cves(
        host,
        ports,
        nvd_api_key=nvd_api_key,
        search_exploits=search_exploits,
        cache_db_path=cache_db_path,
        sploitus_enabled=sploitus_enabled,
        sploitus_timeout=sploitus_timeout,
    )
    return [asdict(r) for r in results]

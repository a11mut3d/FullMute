import aiohttp
import asyncio
import re
import time
from collections import Counter
from typing import Dict, List, Optional, Set, Tuple
from fullmute.utils.logger import setup_logger
from fullmute.utils.persistent_cache import PersistentCache

logger = setup_logger()


class CVECheckResults(dict):
    def __init__(self):
        super().__init__()
        self.completed_lookups = set()


class NVDLookupError(RuntimeError):
    """Raised when the NVD API did not complete a CVE lookup successfully."""


class RateLimiter:
    def __init__(self, rate: float = 50/30, capacity: int = 10):
        self.rate = rate  
        self.capacity = capacity  
        self.tokens = capacity
        self.last_update = time.monotonic()
        self._lock = asyncio.Lock()
        
    async def acquire(self):
        async with self._lock:
            while True:
                now = time.monotonic()
                elapsed = now - self.last_update
                self.tokens = min(
                    self.capacity,
                    self.tokens + elapsed * self.rate,
                )
                self.last_update = now

                if self.tokens >= 1:
                    self.tokens -= 1
                    return

                wait_time = (1 - self.tokens) / self.rate
                logger.debug(f"Rate limiter: waiting {wait_time:.2f}s")
                await asyncio.sleep(wait_time)


class CVEChecker:
    CPE_HINTS = {
        'nginx': [('f5', 'nginx'), ('nginx', 'nginx'), ('igor_sysoev', 'nginx')],
        'openresty': [('openresty', 'openresty')],
        'apache': [('apache', 'http_server'), ('apache', 'httpd')],
        'apache httpd': [('apache', 'http_server'), ('apache', 'httpd')],
        'apache http server': [('apache', 'http_server'), ('apache', 'httpd')],
        'httpd': [('apache', 'http_server'), ('apache', 'httpd')],
        'express.js': [('openjsf', 'express'), ('expressjs', 'express')],
        'expressjs': [('openjsf', 'express'), ('expressjs', 'express')],
        'express': [('openjsf', 'express'), ('expressjs', 'express')],
        'ruby on rails': [('rubyonrails', 'rails')],
        'flask': [('palletsprojects', 'flask'), ('pallets', 'flask')],
        'angular': [('google', 'angular'), ('angularjs', 'angular.js')],
        'moment.js': [('momentjs', 'moment'), ('moment', 'moment')],
        'iis': [
            ('microsoft', 'iis'),
            ('microsoft', 'internet_information_services'),
        ],
        'microsoft-iis': [
            ('microsoft', 'iis'),
            ('microsoft', 'internet_information_services'),
        ],
        'mssql': [('microsoft', 'sql_server')],
        'microsoft sql server': [('microsoft', 'sql_server')],
        'mariadb': [('mariadb', 'mariadb')],
        'mysql': [('oracle', 'mysql'), ('mysql', 'mysql')],
        'postgresql': [('postgresql', 'postgresql')],
        'oracle': [('oracle', 'database_server'), ('oracle', 'database')],
        'openssh': [('openbsd', 'openssh')],
        'dropbear': [
            ('dropbear_ssh_project', 'dropbear_ssh'),
            ('dropbear', 'dropbear'),
        ],
        'libssh': [('libssh', 'libssh')],
        'samba': [('samba', 'samba')],
        'vsftpd': [('vsftpd', 'vsftpd')],
        'proftpd': [('proftpd', 'proftpd')],
        'pure-ftpd': [('pure-ftpd', 'pure-ftpd'), ('pureftpd', 'pure-ftpd')],
        'spring boot': [
            ('springsource', 'spring_framework'),
            ('vmware', 'spring_framework'),
            ('vmware', 'spring_boot'),
        ],
        'spring framework': [
            ('springsource', 'spring_framework'),
            ('vmware', 'spring_framework'),
        ],
        'bitrix': [
            ('bitrix', 'bitrix'),
            ('bitrix24', 'bitrix24'),
            ('bitrix_project', 'bitrix'),
        ],
        'caddy': [('caddyserver', 'caddy'), ('caddy', 'caddy')],
        'traefik': [('traefik', 'traefik')],
        'haproxy': [('haproxy', 'haproxy')],
        'varnish': [('varnish-cache', 'varnish_cache'), ('varnish', 'varnish')],
        'envoy': [('envoyproxy', 'envoy')],
        'werkzeug': [('palletsprojects', 'werkzeug')],
        'uvicorn': [('encode', 'uvicorn')],
        'gunicorn': [('gunicorn', 'gunicorn')],
        'node.js': [('nodejs', 'node.js')],
        'nodejs': [('nodejs', 'node.js')],
        'jetty': [('eclipse', 'jetty'), ('eclipse-foundation', 'jetty')],
        'wildfly': [('redhat', 'wildfly'), ('wildfly', 'wildfly')],
        'weblogic': [('oracle', 'weblogic_server')],
        'websphere': [('ibm', 'websphere_application_server')],
        'lighttpd': [('lighttpd', 'lighttpd')],
        'cowboy': [('erlang','cowboy')],
        'd3.js': [('d3js', 'd3'), ('d3', 'd3')],
        'vue.js': [('vuejs', 'vue.js'), ('vuejs', 'vue')],
        'tomcat': [('apache', 'tomcat')],
        'litespeed': [
            ('litespeedtech', 'litespeed_web_server'),
            ('litespeed-technologies', 'litespeed'),
        ],
        'ghost': [('ghost', 'ghost')],
        'typo3': [('typo3', 'typo3')],
        'modx': [('modx', 'modx')],
        'mediawiki': [('mediawiki', 'mediawiki')],
        'moodle': [('moodle', 'moodle')],
        'umbraco': [('umbraco', 'umbraco')],
        'sitecore': [('sitecore', 'sitecore')],
        'odoo': [('odoo', 'odoo')],
        'discuz!': [('discuz', 'discuzx'), ('discuz', 'discuz')],
        'datalife engine': [
            ('datalife_engine', 'datalife_engine'),
            ('datalife', 'datalife_engine'),
        ],
        'cs-cart': [('cs-cart', 'cs-cart'), ('cscart', 'cscart')],
        'zen cart': [('zen-cart', 'zen_cart'), ('zen_cart', 'zen_cart')],
        'oscommerce': [('oscommerce', 'oscommerce')],
        'next.js': [('vercel', 'next.js'), ('nextjs', 'next.js')],
        'nuxt.js': [('nuxt', 'nuxt.js'), ('nuxtjs', 'nuxt.js')],
        'asp.net mvc': [('microsoft', 'asp.net_mvc')],
        'asp.net core': [('microsoft', 'asp.net_core')],
        'cakephp': [('cakephp', 'cakephp')],
        'phoenix': [('phoenixframework', 'phoenix')],
        'contact form 7': [('rocklobster', 'contact_form_7')],
        'contact-form-7': [('rocklobster', 'contact_form_7')],
        'akismet': [('automattic', 'akismet')],
        'wordfence': [
            ('wordfence', 'wordfence_security'),
            ('wordfence', 'wordfence'),
        ],
        'wordpress seo': [
            ('yoast', 'wordpress_seo'),
            ('yoast', 'yoast_seo'),
        ],
        'wordpress-seo': [
            ('yoast', 'wordpress_seo'),
            ('yoast', 'yoast_seo'),
        ],
        'yoast seo': [
            ('yoast', 'wordpress_seo'),
            ('yoast', 'yoast_seo'),
        ],
        'yoast-seo': [
            ('yoast', 'wordpress_seo'),
            ('yoast', 'yoast_seo'),
        ],
        'woocommerce': [('woocommerce', 'woocommerce')],
        'elementor': [('elementor', 'elementor')],
        'wpforms': [('wpforms', 'wpforms')],
        'updraftplus': [('updraftplus', 'updraftplus')],
        'all in one seo': [('semper-plugins', 'all_in_one_seo_pack')],
        'all-in-one-seo-pack': [('semper-plugins', 'all_in_one_seo_pack')],
        'mongodb': [('mongodb', 'mongodb')],
        'redis': [('redis', 'redis')],
        'sqlite': [('sqlite', 'sqlite')],
        'elasticsearch': [('elastic', 'elasticsearch')],
        'couchdb': [('apache', 'couchdb')],
        'cassandra': [('apache', 'cassandra')],
        'neo4j': [('neo4j', 'neo4j')],
        'influxdb': [('influxdata', 'influxdb')],
        'clickhouse': [('clickhouse', 'clickhouse')],
        'db2': [('ibm', 'db2')],
        'webflow': [('webflow', 'webflow')],
        'squarespace': [('squarespace', 'squarespace')],
        'bigcommerce': [('bigcommerce', 'bigcommerce')],
        'hubspot': [('hubspot', 'hubspot')],
        'typo3': [('typo3', 'typo3')],
        'mediawiki': [('mediawiki', 'mediawiki')],
        'moodle': [('moodle', 'moodle')],
        'sitecore': [('sitecore', 'sitecore')],
        'odoo': [('odoo', 'odoo')],
        'discuz!': [('discuz', 'discuzx'), ('discuz', 'discuz')],
        'datalife engine': [('datalife_engine', 'datalife_engine')],
        'cs-cart': [('cs-cart', 'cs-cart'), ('cscart', 'cscart')],
        'zen cart': [('zen-cart', 'zen_cart')],
        'fastapi': [('tiangolo', 'fastapi'), ('fastapi', 'fastapi')],
        'nestjs': [('nestjs', 'nestjs')],
        'jquery ui': [('jquery', 'jquery_ui'), ('jquery', 'jquery-ui')],
        'popper.js': [('popperjs', 'popper.js'), ('popperjs', 'popper')],
        'chart.js': [('chartjs', 'chart.js'), ('chartjs', 'chart')],
        'socket.io': [('socketio', 'socket.io')],
        'alpine.js': [('alpinejs', 'alpine.js'), ('alpinejs', 'alpine')],
        'handlebars': [('handlebarsjs', 'handlebars')],
        'underscore.js': [('underscorejs', 'underscore')],
        'gsap': [('greensock', 'gsap')],
        'swiper': [('swiperjs', 'swiper')],
        'select2': [('select2', 'select2')],
        'tailwind css': [('tailwindcss', 'tailwindcss')],
        'font awesome': [('fontawesome', 'font_awesome'), ('fontawesome', 'font-awesome')],
        'reolink': [('reolink', 'reolink')],
        'amcrest': [('amcrest', 'amcrest')],
        'foscam': [('foscam', 'foscam')],
        'uniview': [('uniview', 'uniview')],
        'mobotix': [('mobotix', 'mobotix')],
        'pelco': [('pelco', 'pelco')],
        'geovision': [('geovision', 'geovision')],
        'hanwha': [('hanwha', 'hanwha'), ('hanwha', 'techwin')],
        'draytek': [('draytek', 'draytek')],
        'edimax': [('edimax', 'edimax')],
        'netis': [('netis', 'netis')],
        'totolink': [('totolink', 'totolink')],
        'xiaomi': [('xiaomi', 'xiaomi')],
        'arris': [('arris', 'arris')],
        'actiontec': [('actiontec', 'actiontec')],
        'rust': [('rust-lang', 'rust')],
        'elixir': [('elixir-lang', 'elixir')],
        'kotlin': [('jetbrains', 'kotlin')],
        'scala': [('scala-lang', 'scala')],
        'lua': [('lua', 'lua')],
    }

    def __init__(self, nvd_api_key: Optional[str] = None, max_retries: int = 3,
                 initial_delay: float = 1.0, rate_limit: bool = True,
                 cache_db_path: Optional[str] = None,
                 cache_ttl: int = 86400,
                 negative_cache_ttl: int = 21600,
                 request_timeout: float = 45.0):
        self.nvd_api_key = nvd_api_key
        self.nvd_base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.cpe_base_url = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
        self.headers = {
            "Accept": "application/json",
            "User-Agent": "FullMute/1.0 NVD-CVE-Checker",
        }
        if self.nvd_api_key:
            self.headers["apiKey"] = self.nvd_api_key
            
            self.rate_limiter = RateLimiter(rate=50/30, capacity=5) if rate_limit else None
        else:
            
            self.rate_limiter = RateLimiter(rate=5/30, capacity=1) if rate_limit else None

        
        self.max_retries = max_retries
        self.initial_delay = initial_delay
        self._request_timeout = aiohttp.ClientTimeout(
            total=max(5.0, request_timeout),
            connect=min(max(5.0, request_timeout / 2), 20.0),
            sock_read=max(5.0, request_timeout),
        )

        
        self._cache: Dict[str, dict] = {}
        self._cache_ttl = max(0, int(cache_ttl))
        self._negative_cache_ttl = max(0, int(negative_cache_ttl))
        self._persistent_cache = PersistentCache(cache_db_path, "technology_cves")
        self._cpe_catalog_cache = PersistentCache(cache_db_path, "cpe_catalog")
        self._cpe_cache_ttl = 30 * 86400
        self._cpe_negative_cache_ttl = 86400
        self._cpe_hints = {
            self._normalize_cpe_name(name): list(targets)
            for name, targets in self.CPE_HINTS.items()
        }
        self._cache_lock = asyncio.Lock()
        self._inflight: Dict[str, asyncio.Task] = {}
        
        
        self._session: Optional[aiohttp.ClientSession] = None

        
        self.vendor_mapping = {
            
            'wordpress': 'wordpress',
            'joomla': 'joomla',
            'drupal': 'drupal',
            'magento': 'magento',
            'shopify': 'shopify',
            'prestashop': 'prestashop',
            'opencart': 'opencart',
            'woocommerce': 'woocommerce',
            'vbulletin': 'vbulletin',
            'phpbb': 'phpbb',

            
            'laravel': 'laravel',
            'django': 'djangoproject',
            'ruby on rails': 'rubyonrails',
            'express.js': 'openjsf',
            'spring boot': 'springsource',
            'symfony': 'symfony',
            'yii': 'yiiframework',
            'codeigniter': 'codeigniter',
            'flask': 'palletsprojects',

            
            'apache': 'apache',
            'apache httpd': 'apache',
            'apache http server': 'apache',
            'nginx': 'nginx',
            'openssh': 'openbsd',
            'vsftpd': 'vsftpd',
            'proftpd': 'proftpd',
            'microsoft-iis': 'microsoft',
            'iis': 'microsoft',
            'litespeed': 'litespeed-technologies',
            'openresty': 'openresty',
            'caddy': 'caddy',
            'gunicorn': 'gunicorn',
            'node.js': 'nodejs',
            'tomcat': 'apache',
            'jetty': 'eclipse-foundation',

            
            'cisco': 'cisco',
            'mikrotik': 'mikrotik',
            'ubiquiti': 'ubiquiti-networks',
            'tp-link': 'tp-link',
            'd-link': 'd-link',
            'netgear': 'netgear',
            'linksys': 'linksys',
            'asus': 'asus',
            'huawei': 'huawei',
            'tenda': 'tenda-technology',
            'zyxel': 'zyxel',
            'motorola': 'motorola',
            'buffalo': 'buffalo',
            'belkin': 'belkin',
            'synology': 'synology',

            
            'axis': 'axis-communications',
            'hikvision': 'hikvision',
            'dahua': 'dahuatech',
            'ubiquiti': 'ubiquiti-networks',
            'vivotek': 'vivotek',
            'bosch': 'robert-bosch-gmbh',
            'samsung': 'samsung',
            'sony': 'sony',
            'panasonic': 'panasonic',
            'grandstream': 'grandstream',
            'avigilon': 'avigilon',
            'arecont': 'arecont-vision',
            'basler': 'basler-ag',
            'canon': 'canon',
            'flir': 'flir-systems',

            
            'jquery': 'jquery',
            'react': 'facebook',
            'vue.js': 'vuejs',
            'angular': 'angularjs',
            'bootstrap': 'getbootstrap',
            'lodash': 'lodash',
            'moment.js': 'momentjs',
            'axios': 'axios',
            'redux': 'redux',
            'webpack': 'webpack',
            'three.js': 'mrdoob',
            'd3.js': 'd3',

            
            'mysql': 'mysql',
            'mariadb': 'mariadb',
            'postgresql': 'postgresql',
            'mongodb': 'mongodb',
            'redis': 'redis',
            'sqlite': 'sqlite',
            'oracle': 'oracle',
            'microsoft sql server': 'microsoft',
            'mssql': 'microsoft',

            
            'php': 'php',
            'python': 'python',
            'java': 'oracle',
            'node.js': 'nodejs',
            'ruby': 'ruby-lang',
            'go': 'golang',
            'c#': 'microsoft',
            'perl': 'perl',

            
            'akismet': 'akismet',
            'wordfence': 'wordfence',
            'yoast seo': 'yoast',
            'jetpack': 'automattic',
            'woocommerce': 'woocommerce',
            'bitrix': 'bitrix24',
            'contact form 7': 'contact-form-7',
            'all in one seo pack': 'semper-plugins',
            'wpforms': 'wpforms',
            'gravity forms': 'rocketgenius',
            'duplicate post': 'enrique-chavez',
            'updraftplus': 'updraftplus',
            'backup buddy': 'ithemes',
            'sucuri security': 'sucuri',
            'really simple ssl': 'really-simple-plugins',
            'xml sitemap': 'xml-sitemaps',
            'google analytics': 'google',
            'facebook for woocommerce': 'facebook',
            'mailchimp for woocommerce': 'mailchimp',
            'advanced custom fields': 'elliot-condon',
            'elementor': 'elementor',
            'wp mail smtp': 'wp-mail-smtp',
            'amp': 'ampproject',
            'siteorigin widgets': 'siteorigin',
            'so-widgets-bundle': 'siteorigin',
            'gutenberg': 'wordpress',
            'classic editor': 'wordpress',
            'disable comments': 'wordpress',
            'wp super cache': 'automattic',
            'w3 total cache': 'fredrik-soderqvist',
            'wp rocket': 'wp-rocket',
            'really simple ssl': 'really-simple-plugins',
            'ssl zen': 'ssl-zen',
            'better search replace': 'delicious-brains',
            'broken link checker': 'wpmudev',
            'redirection': 'john-garfunkel',
            'rank math': 'meowapps',
            'seopress': 'seopress',
            'aioseo': 'aioseo',
            'nitropack': 'nitropack',
            'cloudflare': 'cloudflare',
            'nginx helper': 'rtcamp',
            'varnish http purge': 'peter-mct',
            'autoptimize': 'futtta',
            'wp fastest cache': 'wpfastestcache',
            'comet cache': 'comet-cache',
            'swift performance': 'swift-performance',
            'pwa': 'pwa-project',
            'progressive web apps': 'pwa-project',
            'push notifications': 'onesignal',
            'onesignal': 'onesignal',
            'web push': 'onesignal',
            'social media': 'addthis',
            'addtoany': 'addtoany',
            'sharethis': 'sharethis',
            'hello dolly': 'wordpress',

            # Additional CMS ecosystems detected by signatures
            'ghost': 'ghost',
            'typo3': 'typo3',
            'modx': 'modx',
            'mediawiki': 'mediawiki',
            'moodle': 'moodle',
            'umbraco': 'umbraco',
            'sitecore': 'sitecore',
            'odoo': 'odoo',
            'discuz!': 'discuz',
            'datalife engine': 'datalife_engine',
            'cs-cart': 'cs-cart',
            'zen cart': 'zen-cart',
            'oscommerce': 'oscommerce',
            'webflow': 'webflow',
            'wix': 'wix',
            'squarespace': 'squarespace',
            'bigcommerce': 'bigcommerce',
            'tilda': 'tilda',
            'hubspot': 'hubspot',

            # Additional frameworks and servers
            'cakephp': 'cakephp',
            'asp.net mvc': 'microsoft',
            'asp.net core': 'microsoft',
            'next.js': 'vercel',
            'nuxt.js': 'nuxt',
            'phoenix': 'phoenixframework',
            'fastapi': 'tiangolo',
            'nestjs': 'nestjs',
            'traefik': 'traefik',
            'haproxy': 'haproxy',
            'varnish': 'varnish-cache',
            'envoy': 'envoyproxy',
            'werkzeug': 'palletsprojects',
            'uvicorn': 'encode',
            'jetty': 'eclipse-foundation',
            'wildfly': 'redhat',
            'weblogic': 'oracle',
            'websphere': 'ibm',
            'lighttpd': 'lighttpd',
            'kestrel': 'microsoft',
            'cowboy': 'erlang',

            # Additional JavaScript libraries
            'jquery ui': 'jquery',
            'popper.js': 'popperjs',
            'chart.js': 'chartjs',
            'socket.io': 'socketio',
            'alpine.js': 'alpinejs',
            'handlebars': 'handlebarsjs',
            'underscore.js': 'underscorejs',
            'gsap': 'greensock',
            'swiper': 'swiperjs',
            'select2': 'select2',
            'tailwind css': 'tailwindcss',
            'font awesome': 'fontawesome',

            # Additional databases
            'elasticsearch': 'elastic',
            'couchdb': 'apache',
            'cassandra': 'apache',
            'neo4j': 'neo4j',
            'influxdb': 'influxdata',
            'clickhouse': 'clickhouse',
            'db2': 'ibm',

            # Additional cameras and routers
            'reolink': 'reolink',
            'amcrest': 'amcrest',
            'foscam': 'foscam',
            'uniview': 'uniview',
            'mobotix': 'mobotix',
            'pelco': 'pelco',
            'geovision': 'geovision',
            'hanwha': 'hanwha',
            'draytek': 'draytek',
            'edimax': 'edimax',
            'netis': 'netis',
            'totolink': 'totolink',
            'xiaomi': 'xiaomi',
            'arris': 'arris',
            'actiontec': 'actiontec',

            # Additional languages
            'rust': 'rust-lang',
            'elixir': 'elixir-lang',
            'kotlin': 'jetbrains',
            'scala': 'scala-lang',
            'lua': 'lua',
        }

    async def check_cves_for_technology(self, name: str, version: str) -> List[Dict]:
        version = (version or '').strip()
        name = (name or '').strip()
        if not version or not name:
            return []

        targets, source = self._resolve_targets(name)
        if targets:
            cves = await self._query_targets(targets, version)
            if cves:
                return cves

        # Explicit curated hints are authoritative. For mapped and unmapped
        # technologies, fall back to the CPE dictionary when the static
        # vendor/product guess produced no matches; the catalog lookup is
        # cached, so this costs one request per technology at most.
        if source == 'explicit':
            return []

        dynamic_targets = [pair for pair in await self._resolve_dynamic_targets(name)
                           if pair not in targets]
        if not dynamic_targets:
            logger.warning(
                "Skipping NVD lookup for detected technology %s %s: "
                "no matching CPE found",
                name,
                version,
            )
            return []

        logger.info(
            "NVD static CPE targets produced no matches for %s %s; "
            "trying discovered CPEs: %s",
            name,
            version,
            dynamic_targets,
        )
        return await self._query_targets(dynamic_targets, version)

    @staticmethod
    def _normalize_cpe_name(value: str) -> str:
        return re.sub(r'[^a-z0-9]+', '_', (value or '').casefold()).strip('_')

    @staticmethod
    def _normalize_cpe_product(value: str) -> str:
        return (value or '').casefold().replace('-', '_')

    @staticmethod
    def _cpe_field(value: str) -> str:
        return re.sub(r'[^A-Za-z0-9._~-]', '_', (value or '').strip())

    def _resolve_targets(self, name: str) -> Tuple[List[Tuple[str, str]], str]:
        key = self._normalize_cpe_name(name)
        hints = self._cpe_hints.get(key)
        if hints:
            return list(dict.fromkeys(hints)), 'explicit'

        vendor = self._map_vendor(name)
        if not vendor:
            return [], 'none'

        pairs = [
            (vendor, product)
            for product in self._build_product_variants(name)
        ]
        return list(dict.fromkeys(pairs)), 'mapped'

    @staticmethod
    def _product_matches_name(product: str, name: str) -> bool:
        product_tokens = {
            token for token in re.split(r'[^a-z0-9]+', product.casefold()) if token
        }
        name_tokens = {
            token
            for token in re.split(
                r'[^a-z0-9]+',
                re.sub(r'[^a-z0-9]+', ' ', name.casefold()),
            )
            if token
        }
        if not product_tokens or not name_tokens:
            return False
        if product_tokens <= name_tokens or name_tokens <= product_tokens:
            return True

        for product_token in product_tokens:
            for name_token in name_tokens:
                shorter = min(len(product_token), len(name_token))
                if shorter < 5:
                    continue
                if product_token.startswith(name_token) or name_token.startswith(product_token):
                    return True
        return False

    async def _resolve_dynamic_targets(self, name: str) -> List[Tuple[str, str]]:
        cache_key = f"cpe_catalog|{self._normalize_cpe_name(name)}"
        cached = self._cpe_catalog_cache.get(cache_key)
        if cached is not None:
            return [tuple(pair) for pair in cached]

        try:
            pairs = await self._fetch_cpe_catalog(name)
        except NVDLookupError as exc:
            logger.warning(
                "CPE catalog lookup failed for %s: %s", name, exc
            )
            return []

        ttl = self._cpe_cache_ttl if pairs else self._cpe_negative_cache_ttl
        self._cpe_catalog_cache.set(cache_key, [list(pair) for pair in pairs], ttl)
        return pairs

    async def _fetch_cpe_catalog(self, name: str) -> List[Tuple[str, str]]:
        counts: Counter = Counter()
        params = {
            'keywordSearch': name,
            'resultsPerPage': 2000,
        }
        start = 0
        for _ in range(2):
            data = await self._nvd_get(
                self.cpe_base_url, params, allow_404=True
            )
            products = data.get('products', []) or []
            for product_entry in products:
                cpe_data = product_entry.get('cpe') or {}
                if cpe_data.get('deprecated'):
                    continue
                criteria = cpe_data.get('cpeName') or ''
                fields = criteria.split(':')
                if (
                    len(fields) < 6
                    or fields[0:2] != ['cpe', '2.3']
                    or fields[2] != 'a'
                ):
                    continue
                vendor = fields[3].casefold()
                product = fields[4].casefold()
                if self._product_matches_name(product, name):
                    counts[(vendor, product)] += 1

            total = int(data.get('totalResults', len(products)))
            start += len(products)
            if not products or start >= total:
                break
            params = dict(params, startIndex=start)

        if not counts:
            return []
        return [pair for pair, _ in counts.most_common(3)]

    def _build_product_variants(self, product: str) -> List[str]:
        raw_name = (product or '').strip()
        if not raw_name:
            return []

        base_variants = []
        normalized = raw_name.lower().replace(' ', '_').replace('-', '_').replace('.', '_')
        for candidate in [raw_name, normalized, raw_name.lower(), raw_name.replace(' ', '_')]:
            if candidate and candidate not in base_variants:
                base_variants.append(candidate)

        alias_map = {
            'apache_http_server': ['apache_http_server', 'http_server', 'httpd', 'apache'],
            'apache': ['apache_http_server', 'http_server', 'httpd', 'apache'],
            'http_server': ['http_server', 'apache_http_server', 'httpd', 'apache'],
            'httpd': ['httpd', 'apache_http_server', 'http_server', 'apache'],
            'nginx': ['nginx', 'nginx_web_server'],
            'nginx_web_server': ['nginx_web_server', 'nginx'],
            'wordpress': ['wordpress'],
            'wp': ['wordpress'],
            'joomla': ['joomla'],
            'drupal': ['drupal'],
            'iis': ['internet_information_services', 'iis'],
            'microsoft_iis': ['internet_information_services', 'iis'],
            'tomcat': ['tomcat', 'apache_tomcat'],
            'apache_tomcat': ['apache_tomcat', 'tomcat'],
            'jquery': ['jquery'],
            'bootstrap': ['bootstrap'],
            'node_js': ['node.js', 'node_js', 'nodejs'],
            'nodejs': ['nodejs', 'node_js'],
            'express_js': ['express'],
            'ruby_on_rails': ['rails'],
            'spring_boot': ['spring_framework'],
            'moment_js': ['moment'],
            'mssql': ['sql_server'],
            'sql_server': ['sql_server'],
            'mariadb': ['mariadb'],
            'bitrix': ['bitrix24', 'bitrix'],
            'bitrix24': ['bitrix24'],
            'openresty': ['openresty'],
            'caddy': ['caddy'],
            'gunicorn': ['gunicorn'],
            'werkzeug': ['werkzeug'],
            'uvicorn': ['uvicorn'],
            'jetty': ['jetty'],
            'wildfly': ['wildfly'],
            'weblogic': ['weblogic_server'],
            'websphere': ['websphere_application_server'],
            'lighttpd': ['lighttpd'],
            'traefik': ['traefik'],
            'haproxy': ['haproxy'],
            'varnish': ['varnish_cache', 'varnish'],
            'envoy': ['envoy'],
            'cowboy': ['cowboy'],
            'redis': ['redis'],
            'mongodb': ['mongodb'],
            'postgresql': ['postgresql'],
            'sqlite': ['sqlite'],
            'elasticsearch': ['elasticsearch'],
            'couchdb': ['couchdb'],
            'cassandra': ['cassandra'],
            'neo4j': ['neo4j'],
            'influxdb': ['influxdb'],
            'clickhouse': ['clickhouse'],
            'db2': ['db2'],
            'cakephp': ['cakephp'],
            'asp_net_mvc': ['asp.net_mvc'],
            'asp_net_core': ['asp.net_core'],
            'next_js': ['next.js'],
            'nuxt_js': ['nuxt.js'],
            'phoenix': ['phoenix'],
            'fastapi': ['fastapi'],
            'nestjs': ['nestjs'],
            'vue_js': ['vue.js', 'vue'],
            'angular': ['angular', 'angularjs'],
            'three_js': ['three.js', 'three'],
            'd3_js': ['d3', 'd3.js'],
            'jquery_ui': ['jquery_ui', 'jquery-ui'],
            'popper_js': ['popper.js', 'popper'],
            'chart_js': ['chart.js', 'chart'],
            'socket_io': ['socket.io', 'socketio'],
            'alpine_js': ['alpine.js', 'alpine'],
            'handlebars': ['handlebars'],
            'underscore_js': ['underscore'],
            'gsap': ['gsap'],
            'swiper': ['swiper'],
            'select2': ['select2'],
            'tailwind_css': ['tailwindcss'],
            'font_awesome': ['font_awesome', 'font-awesome'],
            'oscommerce': ['oscommerce'],
            'zen_cart': ['zen_cart', 'zen-cart'],
            'cs_cart': ['cs-cart', 'cscart'],
            'mediawiki': ['mediawiki'],
            'typo3': ['typo3'],
            'moodle': ['moodle'],
            'umbraco': ['umbraco'],
            'sitecore': ['sitecore'],
            'odoo': ['odoo'],
            'discuz': ['discuz', 'discuzx'],
            'datalife_engine': ['datalife_engine'],
            'ghost': ['ghost'],
            'modx': ['modx'],
        }

        candidates = []
        for variant in base_variants:
            key = variant.lower().replace(' ', '_').replace('-', '_').replace('.', '_')
            for alias in alias_map.get(key, [variant]):
                clean = alias.strip()
                if clean and clean not in candidates:
                    candidates.append(clean)

        if not candidates:
            return [raw_name]

        return candidates

    @staticmethod
    def _parse_version_token(version: str) -> Optional[Tuple[Tuple[int, ...], str]]:
        """Parse leading dotted numeric version plus optional suffix."""
        text = str(version or '').strip()
        if not text:
            return None
        match = re.match(r'^[vV]?\s*(\d+(?:\.\d+)*)(.*)$', text)
        if not match:
            return None
        parts = tuple(int(part) for part in match.group(1).split('.'))
        suffix = match.group(2).strip().lower()
        suffix = re.sub(r'^[\s_.-]+', '', suffix)
        return parts, suffix

    @classmethod
    def _version_parts(cls, version: str) -> Optional[Tuple[int, ...]]:
        parsed = cls._parse_version_token(version)
        return parsed[0] if parsed else None

    @staticmethod
    def _padded_parts(parts: Tuple[int, ...], width: int) -> Tuple[int, ...]:
        return parts + (0,) * (width - len(parts))

    @classmethod
    def _version_matches_cpe(
        cls,
        detected_version: str,
        cpe_version: str,
        cpe_match: Dict,
    ) -> bool:
        detected = cls._parse_version_token(detected_version)
        if detected is None:
            return False
        detected_parts, detected_suffix = detected

        cpe_version = str(cpe_version or '').strip()
        if cpe_version == '-':
            return False

        bound_fields = (
            ('versionStartIncluding', True, True),
            ('versionStartExcluding', False, True),
            ('versionEndIncluding', True, False),
            ('versionEndExcluding', False, False),
        )
        has_bounds = any(cpe_match.get(field) for field, _, _ in bound_fields)

        if cpe_version not in {'', '*'}:
            if '*' in cpe_version:
                prefix = cpe_version.split('*', 1)[0].rstrip('._-')
                parsed_prefix = cls._parse_version_token(prefix)
                if parsed_prefix is None:
                    return False
                prefix_parts = parsed_prefix[0]
                if (
                    len(detected_parts) < len(prefix_parts)
                    or detected_parts[:len(prefix_parts)] != prefix_parts
                ):
                    return False
            elif not has_bounds:
                parsed_cpe = cls._parse_version_token(cpe_version)
                if parsed_cpe is None:
                    return False
                cpe_parts, cpe_suffix = parsed_cpe
                width = max(len(detected_parts), len(cpe_parts))
                if (
                    cls._padded_parts(detected_parts, width)
                    != cls._padded_parts(cpe_parts, width)
                ):
                    return False
                if detected_suffix != cpe_suffix:
                    return False
            else:
                # When NVD provides explicit range bounds together with a
                # concrete criteria version, the criteria version acts as the
                # range base. If the record also specifies an explicit start
                # bound, use that instead of exact equality.
                has_explicit_start = any(
                    cpe_match.get(field)
                    for field in ('versionStartIncluding', 'versionStartExcluding')
                )
                if not has_explicit_start:
                    parsed_cpe = cls._parse_version_token(cpe_version)
                    if parsed_cpe is None:
                        return False
                    cpe_parts = parsed_cpe[0]
                    width = max(len(detected_parts), len(cpe_parts))
                    if cls._padded_parts(detected_parts, width) < cls._padded_parts(cpe_parts, width):
                        return False

        # A wildcard CPE version without explicit bounds means the CVE applies
        # to all versions of the matching product (e.g. NVD OpenSSH entries).
        for field, inclusive, lower_bound in bound_fields:
            bound = cpe_match.get(field)
            if not bound:
                continue
            parsed_bound = cls._parse_version_token(str(bound))
            if parsed_bound is None:
                return False
            bound_parts = parsed_bound[0]
            width = max(len(detected_parts), len(bound_parts))
            detected_cmp = cls._padded_parts(detected_parts, width)
            boundary = cls._padded_parts(bound_parts, width)
            if lower_bound and (
                detected_cmp < boundary if inclusive else detected_cmp <= boundary
            ):
                return False
            if not lower_bound and (
                detected_cmp > boundary if inclusive else detected_cmp >= boundary
            ):
                return False

        return True

    @classmethod
    def _matches_targets(
        cls,
        cve: Dict,
        targets: Set[Tuple[str, str]],
        version: str,
    ) -> bool:
        def find_matching_cpe(value):
            if isinstance(value, dict):
                criteria = value.get('criteria') or value.get('cpe23Uri')
                if criteria and value.get('vulnerable') is True:
                    fields = criteria.split(':')
                    if (
                        len(fields) >= 6
                        and fields[0:2] == ['cpe', '2.3']
                        and fields[2] == 'a'
                    ):
                        pair = (
                            fields[3].casefold(),
                            cls._normalize_cpe_product(fields[4]),
                        )
                        if pair in targets and cls._version_matches_cpe(
                            version,
                            fields[5],
                            value,
                        ):
                            return True
                return any(find_matching_cpe(child) for child in value.values())
            if isinstance(value, list):
                return any(find_matching_cpe(child) for child in value)
            return False

        return find_matching_cpe(cve.get('configurations', []))

    def _add_cve(
        self,
        found_cves: Dict[str, Dict],
        item: Dict,
        applicability: str,
    ) -> bool:
        cve = item.get('cve', {})
        cve_id = cve.get('id')
        if not cve_id:
            return False
        vuln_status = str(cve.get('vulnStatus') or '').strip()
        if vuln_status.casefold() == 'rejected':
            return False
        descriptions = cve.get('descriptions', []) or []
        description = next(
            (
                desc.get('value', '')
                for desc in descriptions
                if isinstance(desc, dict) and desc.get('lang') == 'en'
            ),
            '',
        )
        if not description:
            description = next(
                (
                    desc.get('value', '')
                    for desc in descriptions
                    if isinstance(desc, dict) and desc.get('value')
                ),
                '',
            )
        found_cves[cve_id] = {
            'id': cve_id,
            'cve_id': cve_id,
            'description': description,
            'cvss': self._extract_cvss_data(cve.get('metrics', {}) or {}),
            'published_date': cve.get('published'),
            'last_modified': cve.get('lastModified'),
            'vuln_status': vuln_status or None,
            'references': [
                ref.get('url')
                for ref in cve.get('references', [])
                if isinstance(ref, dict) and ref.get('url')
            ],
            'applicability': applicability,
            'version_range_confirmed': True,
        }
        return True

    def _ensure_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                headers=self.headers,
                timeout=self._request_timeout,
            )
        return self._session

    async def _nvd_get(self, url: str, params: Dict, allow_404: bool = False) -> Dict:
        retries = 0
        delay = self.initial_delay
        while True:
            if self.rate_limiter:
                await self.rate_limiter.acquire()
            try:
                session = self._ensure_session()
                async with session.get(url, params=params) as response:
                    if response.status == 200:
                        return await response.json(content_type=None)
                    if response.status == 404 and allow_404:
                        return {}
                    if response.status in {403, 429}:
                        retry_after = response.headers.get('Retry-After')
                        default_wait = 1.0 if self.nvd_api_key else 6.0
                        try:
                            wait_time = max(
                                delay,
                                float(retry_after) if retry_after else default_wait,
                            )
                        except (TypeError, ValueError):
                            wait_time = max(delay, default_wait)
                        retries += 1
                        if retries >= self.max_retries:
                            raise NVDLookupError(
                                f"NVD rate limit retries exhausted "
                                f"(HTTP {response.status}) for {params}"
                            )
                        logger.warning(
                            "NVD API rate limited (HTTP %s); retrying in %.1fs",
                            response.status,
                            wait_time,
                        )
                        await asyncio.sleep(wait_time)
                        delay *= 2
                        continue
                    if response.status >= 500:
                        retries += 1
                        if retries >= self.max_retries:
                            raise NVDLookupError(
                                f"NVD server error (HTTP {response.status}) "
                                f"for {params}"
                            )
                        wait_time = max(delay, 2.0)
                        logger.warning(
                            "NVD API server error (HTTP %s); retrying in %.1fs",
                            response.status,
                            wait_time,
                        )
                        await asyncio.sleep(wait_time)
                        delay *= 2
                        continue
                    raise NVDLookupError(
                        f"NVD API request failed with HTTP {response.status} "
                        f"for {params}"
                    )
            except NVDLookupError:
                raise
            except Exception as exc:
                retries += 1
                if retries >= self.max_retries:
                    raise NVDLookupError(
                        f"NVD request failed after {self.max_retries} "
                        f"attempts for {params}: {exc}"
                    ) from exc
                logger.warning(
                    "NVD request error (%s); retrying in %.1fs",
                    exc,
                    delay,
                )
                await asyncio.sleep(delay)
                delay *= 2

    async def _query_targets(
        self,
        targets: List[Tuple[str, str]],
        version: str,
    ) -> List[Dict]:
        cpe_queries: List[str] = []
        seen: Set[str] = set()
        for vendor, product in targets:
            cpe_name = (
                f"cpe:2.3:a:{self._cpe_field(vendor)}:"
                f"{self._cpe_field(product)}:{self._cpe_field(version)}"
                f":*:*:*:*:*:*:*"
            )
            if cpe_name.casefold() in seen:
                continue
            seen.add(cpe_name.casefold())
            cpe_queries.append(cpe_name)

        allowed = {
            (vendor.casefold(), self._normalize_cpe_product(product))
            for vendor, product in targets
        }

        found_cves: Dict[str, Dict] = {}
        successful_requests = 0

        for cpe_name in cpe_queries:
            params = {
                'cpeName': cpe_name,
                'resultsPerPage': 2000,
            }
            start_index = 0
            while True:
                if start_index:
                    params['startIndex'] = start_index
                data = await self._nvd_get(
                    self.nvd_base_url, params, allow_404=True
                )
                successful_requests += 1

                vulnerabilities = data.get('vulnerabilities', []) or []
                matched_count = 0
                for item in vulnerabilities:
                    cve = item.get('cve', {})
                    if self._matches_targets(cve, allowed, version):
                        if self._add_cve(
                            found_cves, item, 'nvd_exact_cpe_match'
                        ):
                            matched_count += 1

                total_results = int(
                    data.get('totalResults', len(vulnerabilities))
                )
                next_start = start_index + len(vulnerabilities)
                logger.debug(
                    "NVD returned %s records for %s (%s matched) "
                    "[start=%s, total=%s]",
                    len(vulnerabilities),
                    cpe_name,
                    matched_count,
                    start_index,
                    total_results,
                )
                if not vulnerabilities or next_start >= total_results:
                    break
                start_index = next_start

        if cpe_queries and not successful_requests:
            raise NVDLookupError(
                f"NVD returned no successful responses for {version} "
                f"({', '.join(cpe_queries)})"
            )

        return list(found_cves.values())

    def _extract_cvss_data(self, metrics: Dict) -> Dict:
        metrics = metrics or {}
        metric_keys = (
            ('cvssMetricV40', '4.0'),
            ('cvssMetricV31', '3.1'),
            ('cvssMetricV30', '3.0'),
            ('cvssMetricV2', '2.0'),
        )

        def metric_rank(metric: Dict) -> Tuple[int, int, float]:
            metric_type = str(metric.get('type') or '').casefold()
            source = str(metric.get('source') or '').casefold()
            cvss_data = metric.get('cvssData') or {}
            try:
                score = float(cvss_data.get('baseScore') or 0)
            except (TypeError, ValueError):
                score = 0.0
            primary = 1 if metric_type == 'primary' else 0
            nvd_source = 1 if 'nvd.nist.gov' in source else 0
            return primary, nvd_source, score

        for key, version in metric_keys:
            entries = [m for m in (metrics.get(key) or []) if isinstance(m, dict)]
            if not entries:
                continue
            metric = max(entries, key=metric_rank)
            cvss_data = metric.get('cvssData') or {}
            return {
                'version': version,
                'score': cvss_data.get('baseScore'),
                'severity': (
                    cvss_data.get('baseSeverity')
                    or metric.get('baseSeverity')
                ),
                'vector': cvss_data.get('vectorString'),
            }

        return {}

    def _map_vendor(self, technology_name: str) -> Optional[str]:
        name_key = self._normalize_cpe_name(technology_name)
        normalized_mapping = getattr(self, '_normalized_vendor_mapping', None)
        if normalized_mapping is None:
            normalized_mapping = {
                self._normalize_cpe_name(key): value
                for key, value in self.vendor_mapping.items()
            }
            self._normalized_vendor_mapping = normalized_mapping
        return normalized_mapping.get(name_key)

    async def check_cves_batch(self, technologies: List[Tuple[str, str]]) -> Dict[str, List[Dict]]:
        results = CVECheckResults()
        unique_technologies = list(dict.fromkeys(technologies))
        if not unique_technologies:
            return results

        logger.info(
            "Checking CVEs for %s technologies",
            len(unique_technologies),
        )

        for name, version in unique_technologies:
            cache_key = (
                f"v2|{name.strip().casefold()}|{version.strip().casefold()}"
            )
            try:
                cves = await self._get_or_start_lookup(cache_key, name, version)
            except NVDLookupError as exc:
                logger.error(
                    "NVD lookup failed for %s %s: %s",
                    name,
                    version,
                    exc,
                )
                continue

            results.completed_lookups.add(f"{name} ({version})")
            if cves:
                results[f"{name} ({version})"] = cves
                logger.info(
                    "NVD matched %s CVEs for %s %s",
                    len(cves), name, version,
                )
            else:
                logger.info("NVD matched 0 CVEs for %s %s", name, version)

        logger.info(
            "CVE check completed: %s technologies with CVEs found",
            len(results),
        )
        return results

    async def _get_or_start_lookup(
        self,
        cache_key: str,
        name: str,
        version: str,
    ) -> List[Dict]:
        async with self._cache_lock:
            cached_result = self._cache.get(cache_key)
            if cached_result is not None:
                cache_ttl = cached_result.get(
                    'ttl',
                    self._cache_ttl
                    if cached_result.get('cves')
                    else self._negative_cache_ttl,
                )
                if time.time() - cached_result.get('timestamp', 0) < cache_ttl:
                    return cached_result.get('cves', [])

            persistent_result = self._persistent_cache.get(cache_key)
            if persistent_result is not None:
                ttl = self._cache_ttl if persistent_result else self._negative_cache_ttl
                self._cache[cache_key] = {
                    'cves': persistent_result,
                    'timestamp': time.time(),
                    'ttl': ttl,
                }
                return persistent_result

            task = self._inflight.get(cache_key)
            if task is None:
                task = asyncio.create_task(
                    self._query_and_cache(cache_key, name, version)
                )
                self._inflight[cache_key] = task

        return await asyncio.shield(task)

    async def _query_and_cache(
        self,
        cache_key: str,
        name: str,
        version: str,
    ) -> List[Dict]:
        try:
            cves = await self.check_cves_for_technology(name, version)
            ttl = self._cache_ttl if cves else self._negative_cache_ttl
            self._cache[cache_key] = {
                'cves': cves,
                'timestamp': time.time(),
                'ttl': ttl,
            }
            self._persistent_cache.set(cache_key, cves, ttl)
            return cves
        finally:
            async with self._cache_lock:
                self._inflight.pop(cache_key, None)
    
    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()
            logger.debug("CVE checker HTTP session closed")

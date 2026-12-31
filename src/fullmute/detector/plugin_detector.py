import re
from typing import List, Tuple
from fullmute.utils.logger import setup_logger

logger = setup_logger()

class PluginDetector:
    def __init__(self, url: str, headers: dict, html: str):
        self.url = url
        self.headers = headers
        self.html = html

    def detect_plugins(self) -> dict:
        results = {}


        wp_plugins = self.detect_wordpress_plugins()
        if wp_plugins:
            results['wordpress'] = wp_plugins


        wp_themes = self.detect_wordpress_themes()
        if wp_themes:
            if 'wordpress' not in results:
                results['wordpress'] = []

            results['wordpress_themes'] = wp_themes


        joomla_exts = self.detect_joomla_extensions()
        if joomla_exts:
            results['joomla'] = joomla_exts

        drupal_mods = self.detect_drupal_modules()
        if drupal_mods:
            results['drupal'] = drupal_mods

        bitrix_comps = self.detect_bitrix_components()
        if bitrix_comps:
            results['bitrix'] = bitrix_comps

        return results

    def detect_wordpress_plugins(self) -> List[Tuple[str, str]]:
        plugins = set()


        plugin_pattern1 = r'/wp-content/plugins/([^/\"\'>]+)/'
        matches1 = re.findall(plugin_pattern1, self.html, re.IGNORECASE)
        for plugin in matches1:
            name, slug_version = self._split_slug_version(plugin)
            version = slug_version or self._extract_version_from_path(
                f'/wp-content/plugins/{plugin}/'
            )
            plugins.add((name, version))


        plugin_pattern2 = r'wp-content[\/\\]plugins[\/\\]([^\/\\\"\'>\s]+)/'
        matches2 = re.findall(plugin_pattern2, self.html, re.IGNORECASE)
        for plugin in matches2:
            name, slug_version = self._split_slug_version(plugin)
            version = slug_version or self._extract_version_from_path(
                f'wp-content/plugins/{plugin}/'
            )
            plugins.add((name, version))


        resource_pattern = r'(?:href|src)=["\'][^"\']*wp-content[\/\\]plugins[\/\\]([^\/\\\"\'>\s]+)[\/\\][^"\']*["\']'
        matches3 = re.findall(resource_pattern, self.html, re.IGNORECASE)
        for plugin in matches3:
            name, slug_version = self._split_slug_version(plugin)
            version = slug_version or self._extract_version_from_path(
                f'wp-content/plugins/{plugin}/'
            )
            plugins.add((name, version))


        json_pattern = r'["\']wp[-_]?(?:plugin|extension)["\']\s*:\s*["\']([^"\']+)["\']'
        matches4 = re.findall(json_pattern, self.html, re.IGNORECASE)
        for plugin in matches4:

            clean_plugin = re.sub(r'[^\w\-]', '', plugin)
            if len(clean_plugin) > 2:
                version = self._extract_version_from_text(clean_plugin, self.html)
                plugins.add((clean_plugin, version))

        return list(plugins)

    def detect_wordpress_themes(self) -> List[Tuple[str, str]]:
        themes = set()


        theme_pattern1 = r'/wp-content/themes/([^/\"\'>]+)/'
        matches1 = re.findall(theme_pattern1, self.html, re.IGNORECASE)
        for theme in matches1:
            name, slug_version = self._split_slug_version(theme)
            version = slug_version or self._extract_version_from_path(
                f'/wp-content/themes/{theme}/'
            )
            themes.add((name, version))


        theme_pattern2 = r'wp-content[\/\\]themes[\/\\]([^\/\\\"\'>\s]+)/'
        matches2 = re.findall(theme_pattern2, self.html, re.IGNORECASE)
        for theme in matches2:
            name, slug_version = self._split_slug_version(theme)
            version = slug_version or self._extract_version_from_path(
                f'wp-content/themes/{theme}/'
            )
            themes.add((name, version))


        resource_pattern = r'(?:href|src)=["\'][^"\']*wp-content[\/\\]themes[\/\\]([^\/\\\"\'>\s]+)[\/\\][^"\']*["\']'
        matches3 = re.findall(resource_pattern, self.html, re.IGNORECASE)
        for theme in matches3:
            name, slug_version = self._split_slug_version(theme)
            version = slug_version or self._extract_version_from_path(
                f'wp-content/themes/{theme}/'
            )
            themes.add((name, version))


        for content in self._generator_contents():
            if ' by ' not in f' {content.casefold()} ':
                continue
            theme_part = re.split(r'\s+by\s+', content, maxsplit=1, flags=re.IGNORECASE)[0]
            match = re.match(
                r'\s*([\w\-]{3,})(?:\s+v?(\d+(?:\.\d+)+(?:[-+][0-9A-Za-z.-]+)?))?',
                theme_part,
            )
            if not match:
                continue
            clean_theme = match.group(1)
            version = match.group(2) or self._extract_version_from_text(clean_theme, content)
            themes.add((clean_theme, version))

        return list(themes)

    def _has_joomla_context(self) -> bool:
        if not self.html:
            return False
        markers = (
            r'option=com_[a-z0-9_]+',
            r'/components/com_[a-z0-9_]+',
            r'/media/jui/',
            r'/media/system/js/',
            r'/templates/system/',
            r'<meta[^>]+content=["\'][^"\']*joomla',
        )
        return any(re.search(marker, self.html, re.IGNORECASE) for marker in markers)

    def _has_drupal_context(self) -> bool:
        if not self.html:
            return False
        markers = (
            r'drupalSettings',
            r'Drupal\.behaviors',
            r'data-drupal-',
            r'/sites/default/files/',
            r'/core/misc/drupal',
            r'X-Generator:\s*Drupal',
        )
        return any(re.search(marker, self.html, re.IGNORECASE) for marker in markers)

    def detect_joomla_extensions(self) -> List[Tuple[str, str]]:
        extensions = set()

        if not self._has_joomla_context():
            return []


        comp_pattern = r'/components/com_([^/\"\'>]+)/'
        matches1 = re.findall(comp_pattern, self.html, re.IGNORECASE)
        for ext in matches1:
            version = self._extract_version_from_path(f'/components/com_{ext}/')
            extensions.add((f"com_{ext}", version))

        mod_pattern = r'/modules/mod_([^/\"\'>]+)/'
        matches2 = re.findall(mod_pattern, self.html, re.IGNORECASE)
        for ext in matches2:
            version = self._extract_version_from_path(f'/modules/mod_{ext}/')
            extensions.add((f"mod_{ext}", version))

        plg_pattern = r'/plugins/([^/\"\'>]+)/([^/\"\'>]+)/'
        matches3 = re.findall(plg_pattern, self.html, re.IGNORECASE)
        joomla_plugin_types = {
            'actionlog', 'api', 'authentication', 'captcha', 'content',
            'editors', 'editors-xtd', 'extension', 'fields', 'finder',
            'installer', 'media-action', 'privacy', 'quickicon', 'schemaorg',
            'search', 'system', 'task', 'twofactorauth', 'user',
            'webservices', 'workflow',
        }
        for plugin_type, element in matches3:
            base_element, slug_version = self._split_slug_version(element)
            if plugin_type.casefold() in joomla_plugin_types:
                ext = f"{plugin_type}/{base_element}"
            else:
                ext = base_element
            version = slug_version or self._extract_version_from_path(
                f'/plugins/{plugin_type}/{element}/'
            )
            extensions.add((ext, version))

        return list(extensions)

    def detect_drupal_modules(self) -> List[Tuple[str, str]]:
        modules = set()

        if not self._has_drupal_context():
            return []


        mod_pattern = r'/modules/(?:contrib/|custom/)?([^/\"\'>\s]+)/'
        matches = re.findall(mod_pattern, self.html, re.IGNORECASE)
        for mod in matches:

            if mod.casefold() not in {
                'system', 'user', 'node', 'views', 'contrib', 'custom', 'core'
            }:
                version = self._extract_version_from_path(f'/modules/{mod}/')
                modules.add((mod, version))


        contrib_pattern = r'/sites/(?:all/)?modules/contrib/([^/\"\'>\s]+)/'
        contrib_matches = re.findall(contrib_pattern, self.html, re.IGNORECASE)
        for mod in contrib_matches:
            version = self._extract_version_from_path(
                f'/sites/all/modules/contrib/{mod}/'
            ) or self._extract_version_from_path(f'/modules/contrib/{mod}/')
            modules.add((mod, version))

        return list(modules)

    def _generator_contents(self) -> List[str]:
        contents = []
        for tag in re.findall(r'<meta\b[^>]*>', self.html or '', re.IGNORECASE):
            attrs = {}
            for name, dquoted, squoted in re.findall(
                r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)')""",
                tag,
            ):
                attrs[name.casefold()] = dquoted if dquoted != '' else squoted
            if attrs.get('name', '').strip().casefold() != 'generator':
                continue
            content = attrs.get('content', '').strip()
            if content:
                contents.append(content)
        return contents

    def _extract_version_from_path(self, path_fragment: str) -> str:
        if not self.html or not path_fragment:
            return ""

        escaped_fragment = re.escape(path_fragment)
        # Prefer explicit cache-busting query parameters on a resource URL.
        resource_pattern = (
            rf'["\'][^"\']*{escaped_fragment}[^"\']*["\']'
        )
        resources = re.findall(resource_pattern, self.html, re.IGNORECASE)
        for resource in resources:
            for query_match in re.finditer(
                r'[?&](?:ver|version|v)=v?([0-9]+(?:\.[0-9]+)+(?:-[A-Za-z0-9.-]+)?)',
                resource,
                re.IGNORECASE,
            ):
                return query_match.group(1).strip('.')

        version_patterns = [
            rf'{escaped_fragment}[^"\'<>\s]{{0,200}}?[v._-]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)',
            rf'{escaped_fragment}[^"\'<>\s]{{0,200}}?v([0-9]+\.[0-9]+(?:\.[0-9]+)?)',
            rf'{escaped_fragment}[^"\'<>\s]{{0,200}}?([0-9]+_[0-9]+(?:_[0-9]+)?)',
        ]

        for pattern in version_patterns:
            match = re.search(pattern, self.html, re.IGNORECASE)
            if match:
                return match.group(1).replace('_', '.')

        return ""

    @staticmethod
    def _split_slug_version(slug: str) -> Tuple[str, str]:
        """Split versioned plugin/theme directory names like foo-1.2.3."""
        match = re.match(r'^(.+?)[-_]v?(\d+(?:\.\d+){1,3})$', slug)
        if match:
            return match.group(1), match.group(2)
        return slug, ""

    def _extract_version_from_text(self, item_name: str, text: str) -> str:

        patterns = [
            rf'{re.escape(item_name)}[^a-zA-Z0-9]*v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)',
            rf'{re.escape(item_name)}[^a-zA-Z0-9]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)',
            rf'({item_name}).*?v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)',
        ]

        for pattern in patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match and len(match.groups()) > 0:

                version_group = match.groups()[-1]
                if re.match(r'^[0-9]+(\.[0-9]+)*$', version_group):
                    return version_group

        return ""

    def _is_likely_plugin(self, name: str) -> bool:

        plugin_indicators = [
            'wp_', 'wc_', 'woocom', 'contact', 'social', 'seo', 'cache',
            'backup', 'security', 'gallery', 'slider', 'form', 'captcha'
        ]

        name_lower = name.lower()
        return any(indicator in name_lower for indicator in plugin_indicators) or len(name) <= 50

    def detect_bitrix_components(self) -> List[Tuple[str, str]]:
        components = set()


        comp_pattern = r'/bitrix/components/([^/\"\'\s]+)/([^/\"\'\s]+)/'
        matches = re.findall(comp_pattern, self.html, re.IGNORECASE)
        for vendor, comp_name in matches:
            full_comp = f"{vendor}/{comp_name}"
            version = self._extract_version_from_path(f'/bitrix/components/{vendor}/{comp_name}/')
            components.add((full_comp, version))


        bitrix_comp_pattern = r'bitrix:([^\'\"\s>]+)'
        matches = re.findall(bitrix_comp_pattern, self.html, re.IGNORECASE)
        for comp in matches:
            version = self._extract_version_from_text(comp, self.html)
            components.add((comp, version))


        template_pattern = r'/bitrix/templates/([^/\"\'\s]+)/'
        matches = re.findall(template_pattern, self.html, re.IGNORECASE)
        for template in matches:
            components.add((f"template:{template}", ""))


        include_pattern = r'IncludeComponent\(\s*"([^"]+)"'
        matches = re.findall(include_pattern, self.html, re.IGNORECASE)
        for comp in matches:
            version = self._extract_version_from_text(comp, self.html)
            components.add((comp, version))

        return list(components)

import re
from fullmute.detector.base import BaseDetector
from typing import Dict, List, Any, Tuple


class CMSDetector(BaseDetector):
    GENERATOR_ALIASES = {
        'wordpress': ('wordpress',),
        'joomla': ('joomla',),
        'drupal': ('drupal',),
        'magento': ('magento',),
        'shopify': ('shopify',),
        'prestashop': ('prestashop',),
        'opencart': ('opencart',),
        'woocommerce': ('woocommerce',),
        'vbulletin': ('vbulletin',),
        'phpbb': ('phpbb',),
        'bitrix': ('bitrix',),
        'ghost': ('ghost',),
        'typo3': ('typo3',),
        'modx': ('modx',),
        'mediawiki': ('mediawiki',),
        'moodle': ('moodle',),
        'umbraco': ('umbraco',),
        'sitecore': ('sitecore',),
        'odoo': ('odoo',),
        'discuz!': ('discuz',),
        'datalife engine': ('datalife',),
        'cs-cart': ('cs-cart', 'cscart'),
        'zen cart': ('zen cart', 'zen-cart'),
        'oscommerce': ('oscommerce',),
        'webflow': ('webflow',),
        'wix': ('wix',),
        'squarespace': ('squarespace',),
        'bigcommerce': ('bigcommerce',),
        'tilda': ('tilda',),
        'hubspot': ('hubspot',),
    }

    VERSION_RE = r'v?(\d+(?:\.\d+)+(?:[-+][0-9A-Za-z.-]+)?)'

    def detect(self) -> List[Tuple[str, str]]:
        detected_cms = []

        if not self.signatures:
            return detected_cms

        for cms_name, patterns in self.signatures.items():
            if self._detect_single(cms_name, patterns):
                version = self._extract_version(cms_name, patterns)
                detected_cms.append((cms_name, version))

        return detected_cms

    def _generator_matches(self, cms_name: str, content: str) -> bool:
        aliases = self.GENERATOR_ALIASES.get(
            cms_name.casefold(), (cms_name.casefold(),)
        )
        content_lower = (content or "").casefold()
        return any(alias in content_lower for alias in aliases)

    def _detect_single(self, cms_name: str, patterns: Dict[str, Any]) -> bool:
        must_not_have = patterns.get("must_not_have", [])
        if must_not_have and not self.check_must_not_have(must_not_have):
            return False
        must_have = patterns.get("must_have", [])
        if must_have and not self.check_must_have(must_have):
            return False

        score = 0

        # Strong signal: if meta generator explicitly names this CMS, boost score by 2
        try:
            for content in self.generator_contents():
                if self._generator_matches(cms_name, content):
                    score += 2
                    break
        except Exception:
            pass

        methods = [
            (self.search_in_headers, patterns.get("headers", []), 2),
            (self.search_in_html, patterns.get("html", []), 1),
            (self.search_in_urls, patterns.get("urls", []), 1),
            (self.search_in_cookies, patterns.get("cookies", []), 2),
        ]

        for method, pattern_list, weight in methods:
            if pattern_list and method(pattern_list):
                score += weight
        required_score = 1 if must_have else 2

        return score >= required_score

    def _extract_version(self, cms_name: str, patterns: Dict[str, Any]) -> str:
        version_pattern = patterns.get("version_pattern", "")
        generator_version = self._version_from_generator(cms_name)
        if generator_version:
            return generator_version

        if version_pattern:
            version = self.extract_version_from_headers(version_pattern)
            if version:
                return version

            version = self.extract_version_from_html(version_pattern)
            if version:
                return version

            version = self.extract_version_from_paths(version_pattern)
            if version:
                return version

            version = self.extract_version_from_urls(version_pattern)
            if version:
                return version

            version = self.extract_version_from_cookies(version_pattern)
            if version:
                return version

        # Try extracting a generic version token around the CMS name.
        # Aliases such as Discuz! or WooCommerce are handled by the signature
        # version_pattern first; this is only a conservative fallback.
        try:
            if self.html:
                names = self.GENERATOR_ALIASES.get(
                    cms_name.casefold(), (cms_name,)
                )
                escaped = "|".join(re.escape(name) for name in names)
                fallback_pattern = (
                    rf'(?:{escaped})[^0-9A-Za-z\-_]{{0,20}}?'
                    rf'{self.VERSION_RE}'
                )
                fm = re.search(fallback_pattern, self.html, re.IGNORECASE)
                if fm:
                    return self.clean_version(fm.group(1))
        except Exception:
            pass

        return ""

    def _version_from_generator(self, cms_name: str) -> str:
        """Return the generator version only when it names this CMS.

        The meta generator tag is page-wide, so using it unconditionally makes
        every detected CMS inherit the same version (e.g. WooCommerce getting
        the WordPress version).
        """
        if not self.html:
            return ""

        try:
            for content in self.generator_contents():
                if not self._generator_matches(cms_name, content):
                    continue
                version_match = re.search(
                    r'(?:v(?:ersion)?[ .:=/-]*)?(\d+(?:\.\d+)+(?:[-+][0-9A-Za-z.-]+)?)',
                    content,
                    re.IGNORECASE,
                )
                if version_match:
                    return self.clean_version(version_match.group(1))
        except Exception:
            pass

        return ""

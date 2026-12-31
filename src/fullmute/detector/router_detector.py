import re
from fullmute.detector.base import BaseDetector
from typing import Dict, List, Any, Tuple


class RouterDetector(BaseDetector):
    THRESHOLD = 4

    def detect(self) -> List[Tuple[str, str]]:
        detected_routers = []

        if not self.signatures:
            return detected_routers

        for router_name, patterns in self.signatures.items():
            if self._detect_single(router_name, patterns):
                version = self._extract_version(router_name, patterns)
                detected_routers.append((router_name, version))

        return detected_routers

    def _detect_single(self, router_name: str, patterns: Dict[str, Any]) -> bool:
        must_not_have = patterns.get("must_not_have", [])
        if must_not_have and not self.check_must_not_have(must_not_have):
            return False
        must_have = patterns.get("must_have", [])
        if must_have and not self.check_must_have(must_have):
            return False

        score = 0
        if patterns.get("headers") and self.search_in_headers(patterns["headers"]):
            score += 4
        if patterns.get("weak_headers") and self.search_in_headers(patterns["weak_headers"]):
            score += 1
        if patterns.get("html_strong") and self.search_in_html(patterns["html_strong"]):
            score += 5
        if patterns.get("html_weak") and self.search_in_html(patterns["html_weak"]):
            score += 1
        if patterns.get("html") and self.search_in_html(patterns["html"]):
            score += 2
        if patterns.get("urls") and (
            self.search_in_urls(patterns["urls"]) or self.search_in_paths(patterns["urls"])
        ):
            # Generic paths such as /login are common to almost every site.
            generic = {
                r"^/?login(?:\.html?|\.cgi|\.asp)?$",
                r"^/?index\.(?:html?|asp|php)$",
                r"^/?manage/?$",
                r"^/?admin/?$",
                r"^/?cgi-bin/?$",
            }
            non_generic = [
                p for p in patterns["urls"]
                if not any(re.match(g, p.strip(), re.IGNORECASE) for g in generic)
            ]
            if non_generic and (
                self.search_in_urls(non_generic) or self.search_in_paths(non_generic)
            ):
                score += 3
            else:
                score += 1
        if patterns.get("titles") and self.search_in_title(patterns["titles"]):
            score += 3
        if patterns.get("scripts") and self.search_in_scripts(patterns["scripts"]):
            score += 2
        if patterns.get("paths") and self.search_in_paths(patterns["paths"]):
            score += 2
        if patterns.get("csp") and self.search_in_csp(patterns["csp"]):
            score += 1
        if patterns.get("meta") and self.search_in_meta(patterns["meta"]):
            score += 2
        if patterns.get("favicon") and self.search_in_favicon(patterns["favicon"]):
            score += 2
        if patterns.get("cookies") and self.search_in_cookies(patterns["cookies"]):
            score += 2

        # Check html-patterns inside headers too (CSP may reference vendor domains)
        headers_combined = ' '.join(f"{k}: {v}" for k, v in self.headers.items() if v)
        for field in ("html", "html_strong"):
            for pat in patterns.get(field, []):
                try:
                    if re.search(pat, headers_combined, re.IGNORECASE):
                        score += 1
                        break
                except re.error:
                    if pat.lower() in headers_combined.lower():
                        score += 1
                        break

        # Detect simple JS redirects that point at a vendor-specific path
        try:
            if self.html:
                m = re.search(r"window\.location(?:\.pathname)?\s*=\s*['\"]([^'\"]+)['\"]", self.html)
                if not m:
                    m = re.search(r"location\.href\s*=\s*['\"]([^'\"]+)['\"]", self.html)
                if m:
                    redirect_path = m.group(1)
                    for pat in patterns.get("html_strong", []) + patterns.get("html", []):
                        if re.search(pat, redirect_path, re.IGNORECASE):
                            score += 2
                            break
        except Exception:
            pass

        if patterns.get("must_have"):
            return score >= 1
        return score >= self.THRESHOLD

    def _extract_version(self, router_name: str, patterns: Dict[str, Any]) -> str:
        version_pattern = patterns.get("version_pattern", "")
        if not version_pattern:
            return ""

        for extractor in (
            self.extract_version_from_headers,
            self.extract_version_from_html,
            self.extract_version_from_paths,
            self.extract_version_from_urls,
            self.extract_version_from_meta,
            self.extract_version_from_cookies,
        ):
            try:
                version = extractor(version_pattern)
            except re.error:
                continue
            if version:
                return version
        return ""

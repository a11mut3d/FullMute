import re
from typing import List, Dict, Any, Tuple
from fullmute.detector.base import BaseDetector
from fullmute.utils.logger import setup_logger

logger = setup_logger()


class CameraDetector(BaseDetector):
    # Strong evidence is required to avoid flagging pages that only mention a
    # brand name in passing. A single strong marker (html_strong/urls/title) or
    # a brand header is enough; weak HTML mentions alone are not.
    THRESHOLD = 4

    def __init__(self, url: str, headers: Dict[str, str], html: str, cookies: Dict[str, str], signatures: Dict[str, Any]):
        super().__init__(url, headers, html, cookies, signatures)

    def detect(self) -> List[Tuple[str, str]]:
        detected_cameras = []

        if not self.signatures:
            return detected_cameras

        for camera_name, patterns in self.signatures.items():
            if self._detect_single(camera_name, patterns):
                version = self._extract_version(camera_name, patterns)
                detected_cameras.append((camera_name, version))

        return detected_cameras

    def _detect_single(self, camera_name: str, patterns: Dict[str, Any]) -> bool:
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
        if patterns.get("urls") and (
            self.search_in_urls(patterns["urls"]) or self.search_in_paths(patterns["urls"])
        ):
            score += 3
        if patterns.get("titles") and self.search_in_title(patterns["titles"]):
            score += 3
        if patterns.get("scripts") and self.search_in_scripts(patterns["scripts"]):
            score += 2
        if patterns.get("favicon") and self.search_in_favicon(patterns["favicon"]):
            score += 2
        if patterns.get("meta") and self.search_in_meta(patterns["meta"]):
            score += 2
        if patterns.get("csp") and self.search_in_csp(patterns["csp"]):
            score += 1
        if patterns.get("cookies") and self.search_in_cookies(patterns["cookies"]):
            score += 2
        # Legacy "html" field support
        if patterns.get("html") and self.search_in_html(patterns["html"]):
            score += 2

        return score >= self.THRESHOLD

    def _extract_version(self, camera_name: str, patterns: Dict[str, Any]) -> str:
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

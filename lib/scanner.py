# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

from lib.techniques import TECHNIQUE_REGISTRY
from lib.techniques.base import Finding, combine_injection
from lib.fingerprint import detect_from_headers, detect_from_error
from lib.logger import random_string, ask_question, http_code_status
from lib.tamper import apply_tampers


class ScanResult:
    """Aggregated scan results."""

    def __init__(self):
        self.findings = []
        self.os_type = ''
        self.os_banner = 'Unknown'
        self.os_version = ''
        self.app_type = ''
        self.app_banner = 'Unknown'

    def has_findings(self):
        return len(self.findings) > 0

    def to_dict(self):
        return {
            'technique': [f.to_dict() for f in self.findings],
            'os_type': self.os_type,
            'os_banner': self.os_banner,
            'os_version': self.os_version,
            'app_type': self.app_type,
            'app_banner': self.app_banner,
        }

    @classmethod
    def from_dict(cls, data):
        result = cls()
        result.os_type = data.get('os_type', '')
        result.os_banner = data.get('os_banner', 'Unknown')
        result.os_version = data.get('os_version', '')
        result.app_type = data.get('app_type', '')
        result.app_banner = data.get('app_banner', 'Unknown')
        for t in data.get('technique', []):
            result.findings.append(Finding(
                http_method=t['HTTP_method'],
                param_name=t['Parameter_Name'],
                technique_type=t['Type'],
                payload=t['Payload'],
                move=t.get('move', 0),
                extra=t.get('extra'),
            ))
        return result


class Scanner:
    """Orchestrates the LFI scanning process."""

    def __init__(self, config, http_client):
        self.config = config
        self.client = http_client
        self.logger = config.logger
        self.fingerprint = None

    def run_fingerprint(self, response):
        """Detect backend technology from initial response headers."""
        self.logger.debug('Inspecting for exploitable information in the HTTP response headers.')
        self.fingerprint = detect_from_headers(response.head, self.config)

    def run_scan(self):
        """Run the full scan across all injection points and techniques.

        Returns a ScanResult.
        """
        result = ScanResult()
        target = self.config.target

        # Try POST injection points first, then GET
        for http_method in ('POST', 'GET'):
            has_markers = (target.has_post_markers() if http_method == 'POST'
                           else target.has_get_markers())
            has_params = (bool(target.post_data) if http_method == 'POST'
                          else bool(target.parsed_url.query))

            if not has_markers and not has_params:
                continue

            if has_markers:
                scan_result = self._scan_marked(http_method)
            else:
                scan_result = self._scan_auto(http_method)

            if scan_result == 'Q':
                break
            if scan_result and scan_result.has_findings():
                result = scan_result
                break

        # Parameterless techniques (CGI) — run even without injection points
        if not result.has_findings():
            parameterless_result = self._scan_parameterless()
            if parameterless_result and parameterless_result != 'Q':
                if parameterless_result.has_findings():
                    result = parameterless_result

        # Merge fingerprint info
        if self.fingerprint:
            if not result.os_type and self.fingerprint.os_type:
                result.os_type = self.fingerprint.os_type
            if result.os_banner == 'Unknown' and self.fingerprint.os_banner != 'Unknown':
                result.os_banner = self.fingerprint.os_banner
            if not result.os_version:
                result.os_version = self.fingerprint.os_version
            if not result.app_type and self.fingerprint.app_type:
                result.app_type = self.fingerprint.app_type
            if result.app_banner == 'Unknown':
                result.app_banner = self.fingerprint.app_banner

        # Fill from config when techniques detected OS/app during scanning
        if not result.os_type and self.config.os_type not in ('', 'all'):
            result.os_type = self.config.os_type
        if not result.app_type and self.config.backend_app not in ('', 'all'):
            result.app_type = self.config.backend_app

        # Fill os_banner from os_type if still unknown
        if result.os_type and result.os_banner == 'Unknown':
            result.os_banner = result.os_type.capitalize()

        # Fill app_banner from app_type if still unknown
        if result.app_type and result.app_banner == 'Unknown':
            result.app_banner = result.app_type.upper()

        return result

    def _scan_marked(self, http_method):
        """Scan injection points that the user explicitly marked with '*'."""
        target = self.config.target
        parts, point_count = target.get_injection_points(http_method)
        result = ScanResult()

        for idx in range(point_count):
            self.logger.info(f"testing {http_method} parameter '#{idx + 1}*'")

            finding_result = self._test_injection(parts, idx, http_method,
                                                  f'#{idx + 1}*')
            if finding_result == 'Q':
                return 'Q'
            if finding_result:
                result.findings.extend(finding_result)
                return result

        return result

    def _scan_auto(self, http_method):
        """Auto-enumerate all parameters when no '*' markers are present."""
        target = self.config.target
        result = ScanResult()

        for param_name, parts, idx in target.auto_inject_points(
                http_method, self.config.specify_params, self.config.skip_params):
            self.logger.info(f"testing {http_method} parameter '{param_name}'")

            finding_result = self._test_injection(parts, idx, http_method,
                                                  param_name)
            if finding_result == 'Q':
                return 'Q'
            if finding_result:
                result.findings.extend(finding_result)
                return result

        return result

    def _test_injection(self, parts, idx, http_method, param_label):
        """Test a single injection point with XSS heuristic + all techniques.

        Returns list of Findings on success, 'Q' on quit, None on no findings.
        """
        # XSS heuristic test
        if not self.config.skip_xss:
            xss_result = self._xss_heuristic(parts, idx, http_method, param_label)
            if xss_result == 'Q':
                return 'Q'

        findings = []

        # Run each configured technique
        for tech_id in self.config.techniques:
            tech_class = TECHNIQUE_REGISTRY.get(tech_id)
            if not tech_class:
                continue

            technique = tech_class(self.config, self.client)
            finding = technique.test(parts, idx, http_method, param_label=param_label)

            if finding == 'Q':
                return 'Q'
            if isinstance(finding, Finding):
                findings.append(finding)

        if findings:
            return findings

        self.logger.warning(
            f"(custom) {http_method} parameter '{param_label}' does not seem to be injectable")
        return None

    def _scan_parameterless(self):
        """Run techniques that don't need an LFI injection point."""
        from lib.techniques.php_cgi import PhpCgiTechnique

        result = ScanResult()

        if 'CGI' not in self.config.techniques:
            return result

        technique = PhpCgiTechnique(self.config, self.client)
        finding = technique.test_parameterless()

        if finding == 'Q':
            return 'Q'
        if isinstance(finding, Finding):
            result.findings.append(finding)

        return result

    def _xss_heuristic(self, parts, injection_index, http_method, param_label):
        """Run XSS heuristic test to detect reflections and error messages."""
        marker1 = random_string()
        marker2 = random_string()
        xss_payload = f"'{marker1}<'\">{marker2}"

        full_payload = apply_tampers(self.config.tamper_names, xss_payload)
        test_case = combine_injection(full_payload, injection_index, parts)
        self.logger.payload(test_case)

        if http_method == 'GET':
            resp = self.client.send_request(url_override=test_case)
        else:
            resp = self.client.send_request(post_override=test_case)

        if resp == 'Q':
            return 'Q'
        if resp == '':
            return None

        if resp.status_code != 200:
            self.logger.debug(f'got the http code : {http_code_status(resp.status_code)}')

        if xss_payload in resp.body:
            self.logger.info(
                f"heuristic (XSS) test shows that {http_method} parameter "
                f"'{param_label}' might be vulnerable to cross-site scripting (XSS) attacks",
                bold=True)

        # Try to detect backend from error messages
        error_info = detect_from_error(resp.body)
        if error_info:
            os_type, ext, paths = error_info
            self.logger.debug(
                f"Captured backend physical path from the error message: '{paths[0]}'.")
            self.logger.info(
                f"An error message was captured, which disclosed backend technologies: "
                f"the operating system is '{os_type.capitalize()}' and the backend technology is '{ext.upper()}'.",
                bold=True)

            if not self.config.backend_app or self.config.backend_app == 'all':
                # Don't auto-set, let the technique filtering handle it
                pass

            if self.config.os_type == 'all':
                answer = ask_question(
                    f"Based on the captured error message, the detected operating system "
                    f"is '{os_type.capitalize()}'. Do you want to skip payload testing "
                    f"for other operating systems? [Y/n] ",
                    ['Y', 'n'], 'Y',
                    batch=self.config.batch, answers=self.config.answers)
                if answer == 'Y':
                    self.config.os_type = os_type

        return None

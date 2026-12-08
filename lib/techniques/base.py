# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

from lib.tamper import apply_tampers
from lib.logger import http_code_status


class Finding:
    """A single successful LFI finding."""

    def __init__(self, http_method, param_name, technique_type, payload, move=0, extra=None):
        self.http_method = http_method
        self.param_name = param_name
        self.technique_type = technique_type
        self.payload = payload
        self.move = move
        self.extra = extra or {}

    def to_dict(self):
        d = {
            'HTTP_method': self.http_method,
            'Parameter_Name': self.param_name,
            'Type': self.technique_type,
            'Payload': self.payload,
            'move': self.move,
        }
        if self.extra:
            d['extra'] = self.extra
        return d


class BaseTechnique:
    """Base class for LFI testing techniques."""

    technique_id = ''
    technique_name = ''

    def __init__(self, config, http_client):
        self.config = config
        self.client = http_client
        self.logger = config.logger

    def test(self, parts, injection_index, http_method, param_label=None):
        """Run this technique against the given injection point.

        Args:
            parts: list of strings from splitting on '*'
            injection_index: which injection point to test (0-based)
            http_method: 'GET' or 'POST'
            param_label: display name for the parameter (default: '#N*')

        Returns:
            Finding on success, None on failure, 'Q' on user quit.
        """
        raise NotImplementedError

    def _inject_payload(self, payload_str, injection_index, parts, http_method):
        """Build a full request with the payload injected and send it."""
        full_payload = self.config.prefix + payload_str + self.config.suffix
        full_payload = apply_tampers(self.config.tamper_names, full_payload)
        test_case = combine_injection(full_payload, injection_index, parts)
        self.logger.payload(test_case)

        if http_method == 'GET':
            return self.client.send_request(url_override=test_case), test_case
        else:
            return self.client.send_request(post_override=test_case), test_case

    def _check_response(self, resp):
        """Check if response is valid. Returns False if quit or empty."""
        if resp == 'Q' or resp == '':
            return False
        if resp.status_code != 200:
            self.logger.debug(f'got the http code : {http_code_status(resp.status_code)}')
        return True

    def _should_skip(self, message):
        """Check if this test should be skipped based on --test-skip."""
        for skip_term in self.config.test_skip:
            if skip_term in message:
                self.logger.debug(f"skipping test {message}")
                return True
        return False


def combine_injection(mark, index, parts):
    """Reconstruct the full query/body with the payload at the given injection point."""
    result = ''
    for j in range(len(parts)):
        result += parts[j]
        if j == index:
            result += mark
    return result

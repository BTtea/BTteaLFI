# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

from lib.techniques.base import BaseTechnique, Finding
from lib.logger import random_string


class SsrfTechnique(BaseTechnique):
    """Server-Side Request Forgery (SSRF) detection via OOB callback.

    Starts a local HTTP listener, injects the callback URL into the
    vulnerable parameter, and waits for the target server to make an
    outbound HTTP request.  If the listener receives a callback, SSRF
    is confirmed.
    """

    technique_id = 'SSRF'
    technique_name = 'SSRF detection'

    OOB_TIMEOUT = 5

    def test(self, parts, injection_index, http_method, param_label=None):
        param_name = param_label or f'#{injection_index + 1}*'

        result = self._test_ssrf(
            parts, injection_index, http_method, param_name)
        if result == 'Q':
            return 'Q'
        if isinstance(result, Finding):
            return result

        return None

    def _test_ssrf(self, parts, idx, http_method, param_name):
        cfg = self.config

        if not hasattr(self, '_ssrf_callback_host'):
            from lib.oob_server import resolve_callback_host
            self._ssrf_callback_host = resolve_callback_host(
                cfg, self.logger)
        callback_host = self._ssrf_callback_host

        if not callback_host:
            return None

        msg = "testing SSRF via out-of-band callback"
        if self._should_skip(msg):
            return None
        self.logger.info(msg)

        marker = random_string()

        from lib.oob_server import start_oob_server
        server = start_oob_server(
            cfg, self.logger, timeout=cfg.callback_timeout)
        if not server:
            return None

        callback_url = (f'http://{callback_host}:{server.port}'
                        f'/bttea_ssrf_{marker}')

        self.logger.debug(
            f"OOB listener on port {server.port}, "
            f"callback URL: {callback_url}")

        resp, _ = self._inject_payload(callback_url, idx, parts, http_method)
        if resp == 'Q':
            server.stop()
            return 'Q'

        self.logger.info(
            f"waiting {cfg.callback_timeout}s for SSRF callback...")

        hit = server.check(marker)
        server.stop()

        if hit:
            self.logger.info(
                f"{http_method} parameter '{param_name}' is vulnerable to "
                f"SSRF — the target server made an outbound HTTP request "
                f"to our callback!", bold=True)
            return Finding(
                http_method=http_method,
                param_name=param_name,
                technique_type='SSRF',
                payload=callback_url,
                move=0,
            )

        self.logger.info("no SSRF callback received within timeout")
        return None

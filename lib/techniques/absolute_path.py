# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

from lib.techniques.base import BaseTechnique, Finding
from lib.payloads import load_payloads
from lib.logger import ask_question


class AbsolutePathTechnique(BaseTechnique):
    technique_id = 'AP'
    technique_name = 'absolute path'

    def test(self, parts, injection_index, http_method, param_label=None):
        param_name = param_label or f'#{injection_index + 1}*'
        cfg = self.config

        for os_name, path_type, entry in load_payloads(
                cfg.os_type, cfg.backend_app, cfg.level):
            if path_type != 'absolute_path':
                continue

            msg = f"testing {entry.message}"
            if self._should_skip(msg):
                continue

            self.logger.info(msg)
            resp, test_case = self._inject_payload(
                entry.path, injection_index, parts, http_method)

            if resp == 'Q':
                return 'Q'
            if resp == '':
                continue
            if not self._check_response(resp):
                continue

            if entry.content in resp.body:
                self.logger.info(
                    f"{http_method} parameter '{param_name}' appears to support "
                    f"absolute path injection, allowing access to the '{entry.path}' file.",
                    bold=True)

                if cfg.os_type == 'all':
                    detected_os = os_name.capitalize()
                    self.logger.info(
                        f"Detected that the backend system is likely '{detected_os}'. "
                        f"Switching payloads to {detected_os}.", bold=True)
                    cfg.os_type = os_name

                cfg.found_absolute = True

                return Finding(
                    http_method=http_method,
                    param_name=param_name,
                    technique_type='absolute path',
                    payload=entry.path,
                    move=0,
                )

        return None

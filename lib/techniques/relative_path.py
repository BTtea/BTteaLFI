# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

from lib.techniques.base import BaseTechnique, Finding
from lib.payloads import load_payloads


class RelativePathTechnique(BaseTechnique):
    technique_id = 'RP'
    technique_name = 'relative path'

    def test(self, parts, injection_index, http_method, param_label=None):
        param_name = param_label or f'#{injection_index + 1}*'
        cfg = self.config

        move_start = cfg.path_depth if cfg.path_depth else 1
        move_end = cfg.path_depth if cfg.path_depth else cfg.move

        for os_name, path_type, entry in load_payloads(
                cfg.os_type, cfg.backend_app, cfg.level):
            if path_type != 'relative_path':
                continue

            msg = f"testing {entry.message.replace('absolute path', 'relative path')}"
            if self._should_skip(msg):
                continue

            self.logger.info(msg)

            for depth in range(move_start, move_end + 1):
                traversal = '../' * depth
                payload_path = traversal + entry.path

                resp, test_case = self._inject_payload(
                    payload_path, injection_index, parts, http_method)

                if resp == 'Q':
                    return 'Q'
                if resp == '':
                    continue
                if not self._check_response(resp):
                    continue

                if entry.content in resp.body:
                    self.logger.info(
                        f"{http_method} parameter '{param_name}' appears to support "
                        f"relative path injection, allowing access to the "
                        f"'{payload_path}' file.", bold=True)

                    if cfg.os_type == 'all':
                        detected_os = os_name.capitalize()
                        self.logger.info(
                            f"Detected that the backend system is likely '{detected_os}'. "
                            f"Switching payloads to {detected_os}.", bold=True)
                        cfg.os_type = os_name

                    cfg.found_move = depth

                    return Finding(
                        http_method=http_method,
                        param_name=param_name,
                        technique_type='relative path',
                        payload=payload_path,
                        move=depth,
                    )

        return None

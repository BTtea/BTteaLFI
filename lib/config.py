# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

from pathlib import Path
from lib.logger import Logger
from lib.target import InjectionTarget


class ScanConfig:
    """Immutable-ish scan configuration built from parsed CLI args."""

    VERSION = '3.0#beta.02'
    GITHUB_URL = 'https://github.com/BTtea/BTteaLFI'

    def __init__(self, args):
        self.logger = Logger(args.v)

        # Target
        self.target = InjectionTarget(args.url, args.data, args.cookie)

        # HTTP method (auto-detect POST if --data given)
        self.method = 'POST' if args.method == 'GET' and args.data else args.method

        # Request options
        self.headers = self._build_custom_headers(args.header)
        self.random_agent = args.random_agent
        self.timeout = args.timeout
        self.retries = args.retries

        # Tamper
        self.tamper_names = self._validate_tampers(args.tamper)

        # Testing options
        self.prefix = args.prefix
        self.suffix = args.suffix
        self.level = args.level
        self.move = args.move
        self.move_explicitly_set = getattr(args, '_move_explicitly_set', False)
        self.path_depth = args.path_depth
        self.skip_xss = args.skip_xss
        self.test_skip = [s for s in args.test_skip.split(',') if s]
        self.php_wrapper_target = args.php_wrapper

        # Backend / OS (always lowercase for consistent comparison)
        self.backend_app = args.backend_app.lower()
        self.os_type = args.os.lower()

        # Techniques to test
        self.techniques = self._resolve_techniques(args.technique)

        # Exploitation
        self.lfi_shell = args.lfi_shell
        self.detect_prefix = args.detect_prefix
        self.detect_suffix = args.detect_suffix
        self.dump = args.dump

        # Session / Output
        self.batch = args.batch
        self.answers = args.answer.split(',') if args.answer else []
        self.flush_session = args.flush_session

        # Parameter selection
        self.specify_params = [p for p in args.p.split(',') if p]
        self.skip_params = [p for p in args.skip.split(',') if p]

        # Check for User-Agent conflict
        if 'User-Agent' in self.headers and self.random_agent:
            self.random_agent = False
            self.logger.warning(
                "Using a custom User-Agent header while also specifying '--random-agent'. "
                "Using custom User-Agent.")

        # Check Content-Length / Connection override
        for forbidden in ('Content-Length', 'Connection'):
            if forbidden in self.headers:
                self.logger.warning(
                    f"Defining the {forbidden} header manually is not allowed; it will be set automatically.")
                del self.headers[forbidden]

    def _build_custom_headers(self, header_list):
        headers = {}
        for h in (header_list or []):
            if ':' in h:
                key, value = h.split(':', 1)
                headers[key.strip()] = value.strip()
        return headers

    def _validate_tampers(self, tamper_str):
        if not tamper_str:
            return []
        names = tamper_str.split(',')
        tamper_dir = Path('./tamper')
        available = {f.stem for f in tamper_dir.iterdir()
                     if f.is_file() and f.suffix == '.py'} if tamper_dir.exists() else set()
        for name in names:
            if name not in available:
                self.logger.critical(f"tamper script '{name}' does not exist")
                raise SystemExit(1)
        return names

    def _resolve_techniques(self, technique_str):
        valid = {'AP', 'RP', 'PHP_F'}
        if not technique_str:
            techs = ['AP', 'RP']
            if self.backend_app in ('php', 'all'):
                techs.append('PHP_F')
            return techs

        techs = technique_str.split(',')
        for t in techs:
            if t not in valid:
                self.logger.error(f"Invalid technique '{t}'; only AP, RP, and PHP_F are supported.")
                raise SystemExit(1)
        return techs

    def validate(self):
        """Validate parameter combinations before scanning."""
        target = self.target
        has_get = bool(target.parsed_url.query.replace('*', ''))
        has_post = bool(target.post_data.replace('*', ''))
        has_get_mark = '*' in target.parsed_url.full_url
        has_post_mark = '*' in target.post_data
        has_cookie_mark = '*' in target.cookie

        if self.level >= 3:
            if not (has_get or has_post or target.cookie) and not (has_get_mark or has_post_mark or has_cookie_mark):
                self.logger.critical(
                    "no parameter(s) found for testing (e.g. GET parameter 'action' in 'www.site.com/index.php?action=*')")
                raise SystemExit(1)
        elif not (has_get or has_post) and not (has_get_mark or has_post_mark):
            self.logger.critical(
                "no parameter(s) found for testing (e.g. GET parameter 'action' in 'www.site.com/index.php?action=*')")
            raise SystemExit(1)

        # Validate specify params exist in query
        if self.specify_params:
            get_params = target.get_query_params()
            post_params = target.get_post_params()
            found_in_get = all(k in get_params for k in self.specify_params) if get_params else False
            found_in_post = all(k in post_params for k in self.specify_params) if post_params else False
            if not found_in_get and not found_in_post:
                self.logger.critical("all testable parameters you provided are not present within the given request data")
                raise SystemExit(1)

        if self.move_explicitly_set and self.path_depth != 0:
            self.logger.error("'--move' and '--path-depth' cannot be used at the same time.")
            raise SystemExit(1)

        if self.backend_app in ('php', 'all') and self.php_wrapper_target == '/etc/passwd':
            self.logger.warning(
                "Recommend using --php-wrapper to specify the original value "
                "(e.g., if vuln.php?action=home, then use '--php-wrapper home') "
                "to improve detection of php://filter-based LFI.")

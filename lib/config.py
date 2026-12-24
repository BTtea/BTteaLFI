# BTteaLFI
# Copyright (C) 2024-2027 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import os
from pathlib import Path
from lib.logger import Logger
from lib.target import InjectionTarget
from lib.connection import ProxyConfig, set_proxy, check_tor

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ScanConfig:
    """Immutable-ish scan configuration built from parsed CLI args."""

    VERSION = '3.0#beta.20'
    GITHUB_URL = 'https://github.com/BTtea/BTteaLFI'

    def __init__(self, args):
        self.logger = Logger(args.v)

        # If -r is provided, parse request file and fill in defaults
        if args.r:
            self._apply_request_file(args)

        # --force-ssl: upgrade http to https
        if args.force_ssl and args.url.startswith('http://'):
            args.url = 'https://' + args.url[7:]

        # Target
        self.target = InjectionTarget(args.url, args.data, args.cookie)

        # HTTP method (auto-detect POST if --data given, unless user explicitly set --method)
        if not getattr(args, '_method_explicitly_set', False) and args.method == 'GET' and args.data:
            self.method = 'POST'
        else:
            self.method = args.method

        # Request options
        self.headers = self._build_custom_headers(args.header)
        if hasattr(args, '_request_file_headers'):
            merged = args._request_file_headers.copy()
            merged.update(self.headers)
            self.headers = merged
        self.random_agent = args.random_agent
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
        self.st_range = self._parse_st_range(args.st_range)
        self.phpinfo = args.phpinfo
        self.phpinfo_req = None
        if args.phpinfo_req:
            self.phpinfo_req = self._parse_request_file(args.phpinfo_req)
            if args.force_ssl and self.phpinfo_req['url'].startswith('http://'):
                self.phpinfo_req['url'] = (
                    'https://' + self.phpinfo_req['url'][7:])
            if not self.phpinfo:
                self.phpinfo = self.phpinfo_req['url']
            self.logger.info(
                f"parsed phpinfo request from '{args.phpinfo_req}'")
            self.logger.debug(
                f"  {self.phpinfo_req['method']} "
                f"{self.phpinfo_req['url']}")
        self.callback_host = args.callback_host
        self.callback_port = args.callback_port
        self.callback_timeout = args.callback_timeout
        self.test_skip = [s for s in args.test_skip.split(',') if s]
        self.php_wrap_target = args.php_wrap
        self.php_wrap_explicitly_set = getattr(
            args, '_php_wrap_explicitly_set', False)
        self.suffix_ext = args.suffix_ext

        # Backend / OS (always lowercase for consistent comparison)
        self.backend_app = args.backend_app.lower()
        self.os_type = args.os.lower()

        # Techniques to test
        self.techniques = self._resolve_techniques(
            args.technique, args.skip_technique)
        self.race_count = args.rc_count
        self.tmp_dir = args.tmp_dir.rstrip('/\\') if args.tmp_dir else ''
        self.found_move = args.path_depth if args.path_depth else 0
        self.found_absolute = False

        # Exploitation
        self.os_shell = args.os_shell
        self.web_root = args.web_root
        self.direct_pwn = args.direct_pwn
        self.lfi_shell = args.lfi_shell

        # Log Poisoning
        self.poison_service = args.poison_service
        self.log_path = args.log_path
        self.ssh_port = args.ssh_port
        self.ftp_port = args.ftp_port
        self.smtp_port = args.smtp_port
        self.smb_port = args.smb_port
        self.fd_range = self._parse_fd_range(args.fd_range)
        self.detect_prefix = args.detect_prefix
        self.detect_suffix = args.detect_suffix
        self.dump = args.dump

        # Session / Output
        self.batch = args.batch
        self.answers = args.answer.split(',') if args.answer else []
        self.flush_session = args.flush_session
        self.flush_current_session = args.flush_current_session
        self.fresh_queries = args.fresh_queries

        # Proxy / Tor
        if args.timeout is not None:
            self.timeout = args.timeout
        elif args.proxy or args.proxy_file or args.tor:
            self.timeout = 30
        else:
            self.timeout = 5
        self._setup_proxy(args)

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

    def _setup_proxy(self, args):
        username, password = '', ''
        if args.proxy_cred:
            if ':' not in args.proxy_cred:
                self.logger.error(
                    "--proxy-cred format must be username:password")
                raise SystemExit(1)
            username, password = args.proxy_cred.split(':', 1)

        if args.tor:
            if args.proxy or args.proxy_file:
                self.logger.error(
                    "--tor is incompatible with --proxy / --proxy-file")
                raise SystemExit(1)
            scheme = args.tor_type.lower()
            proxy_url = f"{scheme}://127.0.0.1:{args.tor_port}"
            self.logger.info(
                f"setting Tor proxy: {proxy_url}")
            try:
                proxy_cfg = ProxyConfig(proxy_url)
                set_proxy(proxy_cfg)
            except ValueError as e:
                self.logger.critical(str(e))
                raise SystemExit(1)
            if args.check_tor:
                self.logger.info(
                    "checking Tor connection...")
                try:
                    if check_tor(timeout=self.timeout):
                        self.logger.info(
                            "Tor is properly being used", bold=True)
                    else:
                        self.logger.critical(
                            "it appears that Tor is not properly set. "
                            "Try using --tor-type and/or --tor-port")
                        raise SystemExit(1)
                except Exception as e:
                    self.logger.critical(
                        f"unable to connect via Tor: {e}. "
                        "Please make sure that you have Tor installed "
                        "and running")
                    raise SystemExit(1)
        elif args.proxy_file:
            try:
                proxy_cfg = ProxyConfig.from_file(
                    args.proxy_file, username, password)
                set_proxy(proxy_cfg)
                total = len(proxy_cfg._proxy_list)
                self.logger.info(
                    f"loaded {total} proxies from "
                    f"'{args.proxy_file}' (round-robin)")
            except (ValueError, FileNotFoundError) as e:
                self.logger.critical(str(e))
                raise SystemExit(1)
        elif args.proxy:
            try:
                proxy_cfg = ProxyConfig(
                    args.proxy, username, password)
                set_proxy(proxy_cfg)
                self.logger.info(
                    f"using proxy: {args.proxy}")
            except ValueError as e:
                self.logger.critical(str(e))
                raise SystemExit(1)

        if (args.proxy or args.proxy_file or args.tor) \
                and args.timeout is None:
            self.logger.debug(
                "proxy detected, automatically increasing "
                f"timeout to {self.timeout} seconds")

    def _apply_request_file(self, args):
        """Parse a raw HTTP request file and fill in unset args."""
        req = self._parse_request_file(args.r)
        if not args.url:
            args.url = req['url']
        if not args.data:
            args.data = req['data']
        if not args.cookie:
            args.cookie = req['cookie']
        if not getattr(args, '_method_explicitly_set', False):
            args.method = req['method']
        args._request_file_headers = req['headers']
        self.logger.info(f"parsed HTTP request from '{args.r}'")
        self.logger.debug(f"  {req['method']} {req['url']}")

    def _parse_request_file(self, filepath):
        """Parse a raw HTTP request file (e.g. from Burp Suite).

        Returns dict with: method, url, headers, cookie, data.
        """
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                content = f.read()
        except FileNotFoundError:
            self.logger.critical(f"request file '{filepath}' not found")
            raise SystemExit(1)

        # Normalize line endings
        content = content.replace('\r\n', '\n')

        # Split header section and body
        if '\n\n' in content:
            header_section, body = content.split('\n\n', 1)
        else:
            header_section = content
            body = ''

        lines = header_section.strip().splitlines()
        if not lines:
            self.logger.critical(f"request file '{filepath}' is empty")
            raise SystemExit(1)

        # Parse request line: METHOD /path HTTP/1.x
        request_line = lines[0].strip()
        parts = request_line.split(' ')
        if len(parts) < 2:
            self.logger.critical(f"invalid request line in '{filepath}': {request_line}")
            raise SystemExit(1)
        method = parts[0].upper()
        path = parts[1]

        # Parse headers
        headers = {}
        cookie = ''
        host = ''
        for line in lines[1:]:
            if ':' in line:
                key, value = line.split(':', 1)
                key_stripped = key.strip()
                value_stripped = value.strip()
                lower_key = key_stripped.lower()
                if lower_key == 'host':
                    host = value_stripped
                elif lower_key == 'cookie':
                    cookie = value_stripped
                elif lower_key in ('content-length', 'connection'):
                    continue
                else:
                    headers[key_stripped] = value_stripped

        if not host:
            self.logger.critical(f"no 'Host' header found in request file '{filepath}'")
            raise SystemExit(1)

        # Determine protocol by port or --force-ssl
        protocol = 'http'
        if ':' in host:
            host_part, port_str = host.rsplit(':', 1)
            try:
                if int(port_str) == 443:
                    protocol = 'https'
            except ValueError:
                pass

        url = f"{protocol}://{host}{path}"
        body = body.strip()

        return {
            'method': method,
            'url': url,
            'headers': headers,
            'cookie': cookie,
            'data': body,
        }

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
        tamper_dir = Path(_BASE_DIR) / 'tamper'
        available = {f.stem for f in tamper_dir.iterdir()
                     if f.is_file() and f.suffix == '.py'} if tamper_dir.exists() else set()
        for name in names:
            if name not in available:
                self.logger.critical(f"tamper script '{name}' does not exist")
                raise SystemExit(1)
        return names

    def _parse_st_range(self, st_range_str):
        """Parse --st-range 'MAX-MIN' into (max, min) tuple, or None for defaults."""
        if not st_range_str:
            return None
        parts = st_range_str.split('-')
        if len(parts) != 2:
            self.logger.error(
                f"Invalid --st-range format '{st_range_str}'; "
                f"expected MAX-MIN (e.g. 4096-3900).")
            raise SystemExit(1)
        try:
            high = int(parts[0])
            low = int(parts[1])
        except ValueError:
            self.logger.error(
                f"Invalid --st-range values '{st_range_str}'; "
                f"both must be integers.")
            raise SystemExit(1)
        if high <= low:
            self.logger.error(
                f"Invalid --st-range '{st_range_str}'; "
                f"MAX ({high}) must be greater than MIN ({low}).")
            raise SystemExit(1)
        return (high, low)

    def _parse_fd_range(self, fd_range_str):
        """Parse --fd-range 'MIN-MAX' into (min, max) tuple."""
        parts = fd_range_str.split('-')
        if len(parts) != 2:
            self.logger.error(
                f"Invalid --fd-range format '{fd_range_str}'; "
                f"expected MIN-MAX (e.g. 0-15).")
            raise SystemExit(1)
        try:
            low = int(parts[0])
            high = int(parts[1])
        except ValueError:
            self.logger.error(
                f"Invalid --fd-range values '{fd_range_str}'; "
                f"both must be integers.")
            raise SystemExit(1)
        if high < low:
            self.logger.error(
                f"Invalid --fd-range '{fd_range_str}'; "
                f"MAX ({high}) must be >= MIN ({low}).")
            raise SystemExit(1)
        return (low, high)

    def _resolve_techniques(self, technique_str, skip_str=''):
        valid = {'AP', 'RP', 'PHP_F', 'ST', 'WRAP', 'RFI', 'SSRF', 'GOP', 'RC', 'SUP', 'PEAR', 'CGI'}

        skip_set = set()
        if skip_str:
            for t in skip_str.split(','):
                t = t.strip()
                if t not in valid:
                    self.logger.error(
                        f"Invalid technique '{t}' in --skip-technique; "
                        f"supported: AP, RP, PHP_F, ST, WRAP, RFI, SSRF, GOP, RC, SUP, PEAR, CGI.")
                    raise SystemExit(1)
                skip_set.add(t)

        if not technique_str:
            techs = ['AP', 'RP']
            if self.backend_app in ('php', 'all'):
                techs.append('PHP_F')
            techs.extend(['ST', 'WRAP', 'RFI', 'SSRF', 'GOP', 'RC', 'SUP', 'PEAR', 'CGI'])
        else:
            techs = technique_str.split(',')
            for t in techs:
                if t not in valid:
                    self.logger.error(
                        f"Invalid technique '{t}'; "
                        f"supported: AP, RP, PHP_F, ST, WRAP, RFI, SSRF, GOP, RC, SUP, PEAR, CGI.")
                    raise SystemExit(1)

        if skip_set:
            techs = [t for t in techs if t not in skip_set]
        return techs

    def validate(self):
        """Validate parameter combinations before scanning."""
        target = self.target
        has_get = bool(target.parsed_url.query.replace('*', ''))
        has_post = bool(target.post_data.replace('*', ''))
        has_get_mark = '*' in target.parsed_url.full_url
        has_post_mark = '*' in target.post_data
        has_cookie_mark = '*' in target.cookie

        has_any_param = (has_get or has_post or has_get_mark or has_post_mark)
        if self.level >= 3:
            has_any_param = has_any_param or bool(target.cookie) or has_cookie_mark
        has_parameterless_tech = 'CGI' in self.techniques

        if not has_any_param and not has_parameterless_tech:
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

        if self.log_path and not self.poison_service:
            self.logger.error("'--log-path' requires '--poison-service' to know how to poison the file.")
            raise SystemExit(1)


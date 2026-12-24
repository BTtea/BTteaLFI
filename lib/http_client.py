# BTteaLFI
# Copyright (C) 2024-2027 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import os
from random import choice
from lib.connection import create_connection, SSL_CONTEXT, rotate_proxy
from lib.logger import ask_question

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class HTTPResponse:
    def __init__(self, raw_response):
        header_part, body = raw_response.split('\r\n\r\n', 1)
        header_lines = header_part.splitlines()
        status_line = header_lines[0].strip()
        http_version, status_code, *reason = status_line.split()

        self.raw = raw_response
        self.head = header_part
        self.http_version = http_version
        self.status_code = int(status_code)
        self.reason = ' '.join(reason)

        if self._is_chunked():
            body = self._decode_chunked(body)

        self.body = body.strip()

    def _is_chunked(self):
        for line in self.head.strip().splitlines()[1:]:
            if line.lower().startswith('transfer-encoding:'):
                return 'chunked' in line.lower()
        return False

    @staticmethod
    def _decode_chunked(data):
        decoded = []
        while data:
            line_end = data.find('\r\n')
            if line_end < 0:
                break
            size_str = data[:line_end].split(';', 1)[0].strip()
            try:
                chunk_size = int(size_str, 16)
            except ValueError:
                break
            if chunk_size == 0:
                break
            chunk_start = line_end + 2
            decoded.append(data[chunk_start:chunk_start + chunk_size])
            data = data[chunk_start + chunk_size:]
            if data.startswith('\r\n'):
                data = data[2:]
        return ''.join(decoded)

    def get_header(self, name):
        for line in self.head.strip().splitlines():
            if line.lower().startswith(f"{name.lower()}:"):
                return line.split(':', 1)[1].strip()
        return ''


class HTTPClient:
    """Builds and sends raw HTTP requests via sockets."""

    def __init__(self, config):
        self.config = config
        self._reachability_warned = False

    def send_request(self, url_override=None, post_override=None,
                     extra_headers=None, method_override=None,
                     silent=False):
        """Send a request and return HTTPResponse, or handle user abort.
        Returns HTTPResponse on success, 'Q' on user quit, '' on failure.
        When silent=True, connection errors are not logged (used by
        exploit flows where connection reset is expected).
        """
        cfg = self.config
        target = cfg.target.parsed_url
        logger = cfg.logger

        req = self._build_request(url_override, post_override,
                                  extra_headers, method_override)
        logger.traffic_out(f'HTTP request:\n{req}')

        for attempt in range(cfg.retries):
            try:
                raw = self._send_raw(target, req)
                if raw:
                    resp = HTTPResponse(raw)
                    logger.traffic_in(
                        f'HTTP response ({resp.status_code} {resp.reason}):\n'
                        f'{resp.raw if cfg.logger.verbosity >= 6 else resp.head}')
                    return resp
            except KeyboardInterrupt:
                logger.warning('user aborted during detection phase')
                r = ask_question(
                    "how do you want to proceed? [(K)eep testing/(q)uit] ",
                    ['K', 'q'], 'K', batch=False, answers=None)
                if r == 'K':
                    continue
                return 'Q'
            except Exception:
                rotate_proxy()
                if not silent:
                    logger.critical('connection timed out to the target URL. bttealfi is going to retry the request')

        if not silent and not self._reachability_warned:
            self._reachability_warned = True
            logger.warning(
                "if the problem persists please check that the provided target URL is reachable. "
                "In case that it is, you can try to rerun with switch '--random-agent' "
                "and/or '--tamper option (e.g. --tamper dotslashobfuscate)'", bold=True)
            r = ask_question(
                "there seems to be a continuous problem with connection to the target. "
                "Are you sure that you want to continue? [y/N] ",
                ['Y', 'N'], 'N', batch=cfg.batch, answers=cfg.answers)
            if r == 'N':
                logger.critical("can't establish connection")
                raise SystemExit(1)
        return ''

    def _build_request(self, url_override=None, post_override=None,
                       extra_headers=None, method_override=None):
        cfg = self.config
        target = cfg.target.parsed_url

        # Use overrides or clean originals (strip injection markers)
        if url_override is not None:
            # Extract path and query WITHOUT urlparse to avoid
            # truncating payloads that contain '#' or other special chars.
            # The url_override is a full URL like http://host/path?key=PAYLOAD
            after_scheme = url_override.split('://', 1)
            if len(after_scheme) == 2:
                host_and_rest = after_scheme[1]
            else:
                host_and_rest = after_scheme[0]
            # Split host from path (first / after host)
            slash_pos = host_and_rest.find('/')
            if slash_pos >= 0:
                path_and_query = host_and_rest[slash_pos:]
            else:
                path_and_query = '/'
            # Split path from query (first ? only)
            if '?' in path_and_query:
                uri, query = path_and_query.split('?', 1)
            else:
                uri = path_and_query
                query = ''
        else:
            uri = target.uri
            query = target.query.replace('*', '')

        post_body = post_override if post_override is not None else cfg.target.post_data.replace('*', '')

        request_uri = f"{uri}?{query}" if query else uri

        method = method_override or cfg.method
        req = f"{method} {request_uri} HTTP/1.1\r\n"
        req += f"Host: {target.netloc}\r\n"

        if cfg.target.cookie:
            req += f"Cookie: {cfg.target.cookie}\r\n"

        if 'User-Agent' not in cfg.headers:
            if cfg.random_agent:
                req += f"User-Agent: {self._random_user_agent()}\r\n"
            else:
                req += f"User-Agent: bttealfi/{cfg.VERSION} ({cfg.GITHUB_URL})\r\n"

        req += "Cache-Control: no-cache\r\n"
        req += "Accept: */*\r\n"

        if 'Content-Type' not in cfg.headers:
            if cfg.target.content_type():
                req += f"Content-Type: {cfg.target.content_type()}\r\n"

        for key, value in cfg.headers.items():
            req += f"{key}: {value}\r\n"

        if extra_headers:
            for key, value in extra_headers.items():
                req += f"{key}: {value}\r\n"

        if post_body:
            req += f"Content-Length: {len(post_body.encode())}\r\n"

        req += "Connection: close\r\n\r\n"

        if post_body:
            req += f"{post_body}\r\n"

        return req

    def _send_raw(self, target, req):
        conn = create_connection(
            target.domain, target.port,
            timeout=self.config.timeout,
            use_ssl=(target.protocol == 'https'),
            server_hostname=target.domain)
        try:
            conn.sendall(req.encode())
            response = b''
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                response += data
        finally:
            conn.close()
        return response.decode(errors='replace') if response else ''

    def _random_user_agent(self):
        try:
            with open(os.path.join(_BASE_DIR, 'data', 'txt', 'user-agents.txt')) as f:
                agents = [line.strip() for line in f
                          if line.strip() and not line.strip().startswith('#')]
            return choice(agents) if agents else f'bttealfi/{self.config.VERSION}'
        except FileNotFoundError:
            return f'bttealfi/{self.config.VERSION}'

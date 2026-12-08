# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import random
import socket
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler

RANDOM_PORT_MIN = 49152
RANDOM_PORT_MAX = 65535


class OobCallbackServer:
    """Lightweight HTTP server for out-of-band SSRF detection.

    Listens on a port (random in 49152-65535 by default), records every
    incoming request path, and lets callers check whether a specific
    marker was hit.
    """

    def __init__(self, bind='0.0.0.0', port=0, timeout=5,
                 response_body='ok'):
        self.bind = bind
        self.port = port
        self.timeout = timeout
        self.response_body = response_body
        self._hits = []
        self._lock = threading.Lock()
        self._server = None
        self._thread = None

    def start(self):
        """Start the listener.  Raises OSError on bind failure."""
        handler = self._make_handler()
        if self.port == 0:
            self.port = random.randint(RANDOM_PORT_MIN, RANDOM_PORT_MAX)
        self._server = HTTPServer((self.bind, self.port), handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server = None

    def check(self, marker):
        """Wait up to *timeout* seconds for a request containing *marker*."""
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            with self._lock:
                if any(marker in h for h in self._hits):
                    return True
            time.sleep(0.2)
        return False

    def _make_handler(self):
        server = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                with server._lock:
                    server._hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(server.response_body.encode())

            def do_POST(self):
                self.do_GET()

            def log_message(self, *_):
                pass

        return _Handler


def resolve_callback_host(cfg, logger):
    """Return the callback host, prompting the user if not set.

    The resolved host is saved back to ``cfg.callback_host`` so that
    subsequent techniques reuse the same value without re-prompting.
    """
    if cfg.callback_host:
        return cfg.callback_host

    from lib.logger import ask_question, ask_selection

    logger.warning(
        "SSRF testing technique specified, but '--callback-host' "
        "is not set.")
    answer = ask_question(
        "Do you want to manually specify an IP and continue testing "
        "with this technique? [Y/n] ",
        ['Y', 'n'], 'Y',
        batch=cfg.batch, answers=cfg.answers)
    if answer == 'N':
        return None

    ips = get_local_ips()
    if not ips:
        logger.warning("no local LAN IP addresses found, skipping test")
        return None

    if len(ips) == 1:
        logger.info(f"using local IP {ips[0]} for callback")
        cfg.callback_host = ips[0]
        return ips[0]

    selected = ask_selection(
        "Select an IP address to listen for incoming requests:",
        ips, default=1,
        batch=cfg.batch, answers=cfg.answers)
    cfg.callback_host = selected
    return selected


def start_oob_server(cfg, logger, response_body='ok', timeout=5):
    """Create and start an OOB server, handling port-bind failures.

    Returns the running server, or None if startup failed and the
    user chose not to retry.
    """
    from lib.logger import ask_question

    port = cfg.callback_port
    server = OobCallbackServer(
        port=port, timeout=timeout, response_body=response_body)

    try:
        server.start()
        return server
    except OSError:
        if port:
            logger.warning(
                f"failed to bind callback listener on port {port} "
                f"(permission denied or port in use)")
            fallback = ask_question(
                f"Cannot bind to port {port}. "
                f"Use a random port instead? [Y/n] ",
                ['Y', 'n'], 'Y',
                batch=cfg.batch, answers=cfg.answers)
            if fallback == 'N':
                return None
            server = OobCallbackServer(
                timeout=timeout, response_body=response_body)
            try:
                server.start()
                return server
            except OSError:
                pass
        logger.warning("failed to start callback listener, skipping test")
        return None


def get_local_ips():
    """Return a list of non-loopback IPv4 addresses on this machine."""
    ips = []
    try:
        for info in socket.getaddrinfo(
                socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip != '127.0.0.1' and ip not in ips:
                ips.append(ip)
    except socket.gaierror:
        pass
    return ips

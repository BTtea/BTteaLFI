# BTteaLFI
# Copyright (C) 2024-2027 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import re
import socket
import ssl
import struct
import base64

# Pentest tool: skip certificate verification for self-signed / invalid certs
SSL_CONTEXT = ssl.create_default_context()
SSL_CONTEXT.check_hostname = False
SSL_CONTEXT.verify_mode = ssl.CERT_NONE

_PROXY_RE = re.compile(
    r'^(?P<scheme>https?|socks[45])://'
    r'(?:(?P<user>[^:@]+):(?P<pass>[^@]+)@)?'
    r'(?P<host>[^:/?#]+)'
    r'(?::(?P<port>\d+))?/?$',
    re.IGNORECASE)

_proxy_config = None


class ProxyConfig:
    __slots__ = ('scheme', 'host', 'port', 'username', 'password',
                 '_proxy_list', '_proxy_idx')

    def __init__(self, proxy_url, username=None, password=None):
        m = _PROXY_RE.match(proxy_url)
        if not m:
            raise ValueError(f"invalid proxy URL: {proxy_url}")
        self.scheme = m.group('scheme').lower()
        self.host = m.group('host')
        default_port = 1080 if self.scheme.startswith('socks') else 8080
        self.port = int(m.group('port') or default_port)
        self.username = username or m.group('user') or ''
        self.password = password or m.group('pass') or ''
        self._proxy_list = None
        self._proxy_idx = 0

    @classmethod
    def from_file(cls, filepath, username=None, password=None):
        proxies = []
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if '://' not in line:
                    line = 'http://' + line
                proxies.append(line)
        if not proxies:
            raise ValueError(f"no proxies found in {filepath}")
        cfg = cls(proxies[0], username, password)
        cfg._proxy_list = proxies
        cfg._proxy_idx = 0
        return cfg

    def rotate(self):
        if not self._proxy_list or len(self._proxy_list) < 2:
            return
        self._proxy_idx = (self._proxy_idx + 1) % len(self._proxy_list)
        url = self._proxy_list[self._proxy_idx]
        m = _PROXY_RE.match(url)
        if m:
            self.scheme = m.group('scheme').lower()
            self.host = m.group('host')
            default_port = 1080 if self.scheme.startswith('socks') else 8080
            self.port = int(m.group('port') or default_port)
            if m.group('user'):
                self.username = m.group('user')
                self.password = m.group('pass') or ''


def set_proxy(proxy_config):
    global _proxy_config
    _proxy_config = proxy_config


def get_proxy():
    return _proxy_config


def rotate_proxy():
    if _proxy_config:
        _proxy_config.rotate()


def _socks5_connect(proxy_host, proxy_port, dest_host, dest_port,
                    username='', password='', timeout=10):
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        if username:
            sock.sendall(b'\x05\x02\x00\x02')
        else:
            sock.sendall(b'\x05\x01\x00')

        resp = sock.recv(2)
        if len(resp) < 2 or resp[0] != 0x05:
            raise ConnectionError("SOCKS5 proxy: invalid greeting response")

        if resp[1] == 0x02:
            u = username.encode()
            p = password.encode()
            sock.sendall(b'\x01' + bytes([len(u)]) + u
                         + bytes([len(p)]) + p)
            auth_resp = sock.recv(2)
            if len(auth_resp) < 2 or auth_resp[1] != 0x00:
                raise ConnectionError(
                    "SOCKS5 proxy: authentication failed")
        elif resp[1] == 0xFF:
            raise ConnectionError(
                "SOCKS5 proxy: no acceptable auth method")

        host_bytes = dest_host.encode()
        port_bytes = struct.pack('!H', dest_port)
        sock.sendall(b'\x05\x01\x00\x03'
                     + bytes([len(host_bytes)]) + host_bytes
                     + port_bytes)

        reply = sock.recv(10)
        if len(reply) < 2 or reply[1] != 0x00:
            codes = {
                0x01: 'general failure',
                0x02: 'connection not allowed',
                0x03: 'network unreachable',
                0x04: 'host unreachable',
                0x05: 'connection refused',
                0x06: 'TTL expired',
                0x07: 'command not supported',
                0x08: 'address type not supported',
            }
            code = reply[1] if len(reply) > 1 else 0
            raise ConnectionError(
                f"SOCKS5 proxy: connect failed "
                f"({codes.get(code, f'code {code}')})")

        if len(reply) >= 4:
            atyp = reply[3]
            if atyp == 0x01:
                remaining = 4 + 2 - (len(reply) - 4)
            elif atyp == 0x03:
                if len(reply) > 4:
                    remaining = 1 + reply[4] + 2 - (len(reply) - 4)
                else:
                    remaining = 0
            elif atyp == 0x04:
                remaining = 16 + 2 - (len(reply) - 4)
            else:
                remaining = 0
            if remaining > 0:
                sock.recv(remaining)

        return sock
    except Exception:
        sock.close()
        raise


def _socks4_connect(proxy_host, proxy_port, dest_host, dest_port,
                    username='', timeout=10):
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        userid = (username or '').encode()
        host_bytes = dest_host.encode()
        port_bytes = struct.pack('!H', dest_port)
        # SOCKS4a: use invalid IP 0.0.0.x + append hostname
        sock.sendall(b'\x04\x01' + port_bytes
                     + b'\x00\x00\x00\x01'
                     + userid + b'\x00'
                     + host_bytes + b'\x00')

        resp = sock.recv(8)
        if len(resp) < 2 or resp[1] != 0x5A:
            raise ConnectionError(
                f"SOCKS4 proxy: connect failed (code {resp[1]:#x})")
        return sock
    except Exception:
        sock.close()
        raise


def _http_connect(proxy_host, proxy_port, dest_host, dest_port,
                  username='', password='', timeout=10):
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        req = f"CONNECT {dest_host}:{dest_port} HTTP/1.1\r\n"
        req += f"Host: {dest_host}:{dest_port}\r\n"
        if username:
            cred = base64.b64encode(
                f"{username}:{password}".encode()).decode()
            req += f"Proxy-Authorization: Basic {cred}\r\n"
        req += "\r\n"
        sock.sendall(req.encode())

        response = b''
        while b'\r\n\r\n' not in response:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk

        status_line = response.split(b'\r\n', 1)[0].decode(errors='replace')
        parts = status_line.split(' ', 2)
        if len(parts) < 2 or not parts[1].startswith('2'):
            raise ConnectionError(
                f"HTTP CONNECT proxy: {status_line}")
        return sock
    except Exception:
        sock.close()
        raise


class _ProxyRelay:
    """Transparent wrapper for HTTP proxy relay (non-CONNECT) mode.

    When an HTTP proxy is used for a plain HTTP target, the proxy
    expects the full URL in the request line instead of a CONNECT
    tunnel.  This wrapper intercepts sendall/send and rewrites the
    HTTP request line automatically so callers don't need changes.
    """

    __slots__ = ('_sock', '_prefix', '_auth')

    def __init__(self, sock, dest_host, dest_port, auth_header=b''):
        self._sock = sock
        self._prefix = f'http://{dest_host}:{dest_port}'.encode()
        self._auth = auth_header

    def sendall(self, data):
        return self._sock.sendall(self._rewrite(data))

    def send(self, data):
        return self._sock.send(self._rewrite(data))

    def _rewrite(self, data):
        if not data or len(data) < 10:
            return data
        sp1 = data.find(b' ')
        if sp1 < 1 or sp1 > 10:
            return data
        sp2 = data.find(b' ', sp1 + 1)
        if sp2 < 0:
            return data
        path = data[sp1 + 1:sp2]
        if not path.startswith(b'/'):
            return data
        rewritten = data[:sp1 + 1] + self._prefix + data[sp1 + 1:]
        if self._auth:
            crlf = rewritten.find(b'\r\n')
            if crlf >= 0:
                rewritten = (rewritten[:crlf + 2]
                             + self._auth
                             + rewritten[crlf + 2:])
        return rewritten

    def __getattr__(self, name):
        return getattr(self._sock, name)


def create_socket(host, port, timeout=10, rcvbuf=None,
                  target_is_ssl=True):
    proxy = _proxy_config
    if proxy:
        if proxy.scheme == 'socks5':
            sock = _socks5_connect(
                proxy.host, proxy.port, host, port,
                proxy.username, proxy.password, timeout)
        elif proxy.scheme == 'socks4':
            sock = _socks4_connect(
                proxy.host, proxy.port, host, port,
                proxy.username, timeout)
        elif target_is_ssl:
            sock = _http_connect(
                proxy.host, proxy.port, host, port,
                proxy.username, proxy.password, timeout)
        else:
            sock = socket.create_connection(
                (proxy.host, proxy.port), timeout=timeout)
            auth = b''
            if proxy.username:
                cred = base64.b64encode(
                    f'{proxy.username}:{proxy.password}'.encode())
                auth = b'Proxy-Authorization: Basic ' + cred + b'\r\n'
            if rcvbuf is not None:
                try:
                    sock.setsockopt(
                        socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
                except OSError:
                    pass
            return _ProxyRelay(sock, host, port, auth)
        if rcvbuf is not None:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
            except OSError:
                pass
        return sock
    if rcvbuf is not None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        sock.connect((host, port))
        return sock
    return socket.create_connection((host, port), timeout=timeout)


def create_connection(host, port, timeout=10, use_ssl=False,
                      server_hostname=None):
    conn = create_socket(host, port, timeout, target_is_ssl=use_ssl)
    if use_ssl:
        conn = SSL_CONTEXT.wrap_socket(
            conn, server_hostname=server_hostname or host)
    return conn


def check_tor(timeout=10):
    conn = create_connection('check.torproject.org', 443,
                             timeout=timeout, use_ssl=True)
    try:
        req = (b"GET /api/ip HTTP/1.1\r\n"
               b"Host: check.torproject.org\r\n"
               b"Connection: close\r\n\r\n")
        conn.sendall(req)
        response = b''
        while True:
            data = conn.recv(4096)
            if not data:
                break
            response += data
    finally:
        conn.close()

    body = response.decode(errors='replace')
    if '"IsTor":true' in body or '"IsTor": true' in body:
        return True
    return False

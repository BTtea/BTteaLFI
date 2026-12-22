# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import re
import socket
from lib.connection import create_socket, SSL_CONTEXT
from lib.target import ParsedURL


def fetch_phpinfo(config):
    """Fetch phpinfo output from the configured URL.

    Returns the phpinfo HTML text on success, None on failure.
    """
    parsed = ParsedURL(config.phpinfo)
    raw = config.phpinfo_req

    if raw:
        method = raw['method']
        uri = parsed.uri
        if parsed.query:
            uri += '?' + parsed.query
        hdrs = f"{method} {uri} HTTP/1.1\r\n"
        hdrs += f"Host: {parsed.netloc}\r\n"
        if raw.get('cookie'):
            hdrs += f"Cookie: {raw['cookie']}\r\n"
        for k, v in raw.get('headers', {}).items():
            hdrs += f"{k}: {v}\r\n"
        body = raw.get('data', '')
        if body:
            hdrs += f"Content-Length: {len(body.encode())}\r\n"
            if 'Content-Type' not in raw.get('headers', {}):
                hdrs += ("Content-Type: application/x-www-form-"
                         "urlencoded\r\n")
        hdrs += "Connection: close\r\n\r\n"
        req = hdrs + body
    else:
        uri = parsed.uri
        if parsed.query:
            uri += '?' + parsed.query
        req = (
            f"GET {uri} HTTP/1.1\r\n"
            f"Host: {parsed.netloc}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        )
    try:
        conn = create_socket(
            parsed.domain, parsed.port,
            timeout=config.timeout,
            target_is_ssl=(parsed.protocol == 'https'))
        if parsed.protocol == 'https':
            conn = SSL_CONTEXT.wrap_socket(
                conn, server_hostname=parsed.domain)
        try:
            conn.sendall(req.encode())
            data = b''
            while True:
                chunk = conn.recv(8192)
                if not chunk:
                    break
                data += chunk
        finally:
            conn.close()

        text = data.decode(errors='replace')
        if ('phpinfo()' in text or 'PHP Version' in text
                or 'PHP License' in text):
            return text
        return None
    except (OSError, socket.timeout):
        return None


def extract_phpinfo_value(phpinfo_text, directive):
    """Extract a PHP directive value from phpinfo HTML or text.

    phpinfo shows two columns: Local Value and Master Value.
    We prefer the Local Value (first match).
    """
    escaped = re.escape(directive)

    # HTML table format
    match = re.search(
        escaped + r'\s*</td>\s*<td[^>]*>([^<]*)</td>',
        phpinfo_text)
    if match:
        val = match.group(1).strip()
        if val and val not in ('no value', ''):
            return val

    # Plain text format: directive => local_value => master_value
    match = re.search(
        escaped + r'\s+=>\s+(\S+)', phpinfo_text)
    if match:
        val = match.group(1).strip()
        if val and val not in ('no', 'no value'):
            return val

    return None

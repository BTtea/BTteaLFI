# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import socket
import ssl

# Pentest tool: skip certificate verification for self-signed / invalid certs
SSL_CONTEXT = ssl.create_default_context()
SSL_CONTEXT.check_hostname = False
SSL_CONTEXT.verify_mode = ssl.CERT_NONE


def create_connection(host, port, timeout=10, use_ssl=False,
                      server_hostname=None):
    """Create a TCP connection, optionally wrapped with SSL.

    This is the single point for all outgoing connections.
    Future proxy/SOCKS/Tor support will be added here.
    """
    conn = socket.create_connection((host, port), timeout=timeout)
    if use_ssl:
        conn = SSL_CONTEXT.wrap_socket(
            conn, server_hostname=server_hostname or host)
    return conn

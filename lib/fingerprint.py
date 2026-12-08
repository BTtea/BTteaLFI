# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import re
from lib.logger import ask_question


class ServerFingerprint:
    """Detected backend technology and OS information."""

    def __init__(self):
        self.os_type = ''       # 'linux' or 'windows'
        self.os_version = ''    # e.g. 'Ubuntu', 'Win64'
        self.os_banner = 'Unknown'
        self.app_type = ''      # e.g. 'php', 'aspx', 'jsp' (always lowercase)
        self.app_banner = 'Unknown'
        self.http_banner = ''

    def show_banner(self):
        os_display = self.os_banner if self.os_banner != 'Unknown' else 'Unknown'
        app_display = self.app_banner if self.app_banner != 'Unknown' else 'Unknown'
        return (f"web server operating system: {os_display}\n"
                f"web application technology: {app_display}")


def detect_from_headers(headers_str, config):
    """Detect backend technology and OS from HTTP response headers.

    May modify config.backend_app and config.os_type based on user confirmation.
    Returns a ServerFingerprint.
    """
    fp = ServerFingerprint()
    logger = config.logger
    head_lower = headers_str.lower()

    # Detect backend technology
    backend_apps = ['php', 'aspx', 'jsp']
    for app in backend_apps:
        detected = False

        if app in head_lower:
            detected = True
            logger.info(f"Detected that the HTTP response headers disclose the backend technology as '{app.upper()}'.", bold=True)

        if config.target.parsed_url.uri.endswith(f'.{app}'):
            detected = True
            logger.info(f"Detected URI suffix is '.{app}'.", bold=True)

        if detected and config.backend_app == 'all':
            answer = ask_question(
                f"The detected backend technology appears to be '{app.upper()}'. "
                f"Would you like to skip payload tests targeting other backend technologies? [Y/n] ",
                ['Y', 'n'], 'Y',
                batch=config.batch, answers=config.answers)
            if answer == 'Y':
                fp.app_type = app
                config.backend_app = app
                break

    if not fp.app_type and config.backend_app != 'all':
        fp.app_type = config.backend_app

    # Detect OS
    os_signatures = {
        'centos': 'linux', 'unix': 'linux', 'ubuntu': 'linux',
        'debian': 'linux', 'win32': 'windows', 'win64': 'windows',
    }
    for signature, os_name in os_signatures.items():
        if signature in head_lower:
            fp.os_type = os_name
            fp.os_version = signature.capitalize()
            logger.info(
                f"Detected that the HTTP response header discloses the operating system type as '{fp.os_version}'",
                bold=True)

            if config.os_type == 'all':
                answer = ask_question(
                    f"The detected operating system appears to be '{os_name}'. "
                    f"Do you want to skip payload tests intended for other operating systems? [Y/n] ",
                    ['Y', 'n'], 'Y',
                    batch=config.batch, answers=config.answers)
                if answer == 'Y':
                    config.os_type = os_name
            break

    if not fp.os_type and config.os_type != 'all':
        fp.os_type = config.os_type

    # Build banners
    server = _get_header_value(headers_str, 'Server')
    x_powered = _get_header_value(headers_str, 'X-Powered-By')

    fp.http_banner = server
    banner_parts = []
    if server:
        banner_parts.append(server.replace(x_powered, '').strip())
    if x_powered:
        banner_parts.append(x_powered)
    elif fp.app_type:
        banner_parts.append(fp.app_type.upper())
    fp.app_banner = ', '.join(p for p in banner_parts if p) or 'Unknown'

    if fp.os_version:
        fp.os_banner = f'{fp.os_version} {fp.os_type}'
    elif fp.os_type:
        fp.os_banner = fp.os_type.capitalize()
    else:
        fp.os_banner = 'Unknown'

    return fp


def detect_from_error(response_body):
    """Try to detect backend technology from PHP/ASP error messages.

    Returns (os_type, file_extension, paths) or None.
    """
    pattern = re.compile(
        r"(Fatal error|Deprecated|Warning).*? in .*? on line .*?\d+", re.DOTALL)
    match = pattern.search(response_body)
    if not match:
        return None

    error_text = match.group(0)
    exts = ['.php', '.aspx', '.asp', '.jsp']
    for ext in exts:
        file_pattern = re.compile(
            rf"[^\s\"'>]+{re.escape(ext)}(?=[^A-Za-z0-9]|$)", re.IGNORECASE)
        paths = file_pattern.findall(error_text)
        if paths:
            os_type = 'linux'
            for p in paths:
                if re.match(r'^[A-Za-z]:[\\/]', p):
                    os_type = 'windows'
                    break
            return os_type, ext[1:], paths
    return None


def _get_header_value(head, key):
    for line in head.strip().splitlines():
        if line.lower().startswith(f"{key.lower()}:"):
            return line.split(':', 1)[1].strip()
    return ''

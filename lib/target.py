# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

from urllib.parse import urlparse


class ParsedURL:
    def __init__(self, url):
        if not url.startswith('http'):
            url = f'http://{url}'
        parsed = urlparse(url)
        self.full_url = url
        self.netloc = parsed.netloc
        self.protocol = parsed.scheme
        self.domain = parsed.netloc.split(':', 1)[0]
        self.port = parsed.port if parsed.port else (443 if self.protocol == 'https' else 80)
        self.uri = parsed.path or '/'
        self.query = parsed.query

    def __str__(self):
        return self.full_url


class InjectionTarget:
    """Represents a target with injection points marked by '*'."""

    def __init__(self, url_str, post_data='', cookie=''):
        self.parsed_url = ParsedURL(url_str)
        self.post_data = post_data
        self.cookie = cookie

    def get_injection_points(self, http_method):
        raw = self.post_data if http_method == 'POST' else self.parsed_url.full_url
        parts = raw.split('*')
        count = len(parts) - 1
        return parts, count

    def has_injection_markers(self):
        return '*' in self.parsed_url.full_url or '*' in self.post_data

    def has_get_markers(self):
        return '*' in self.parsed_url.query

    def has_post_markers(self):
        return '*' in self.post_data

    def get_query_params(self):
        return _parse_query(self.parsed_url.query, '&', '=')

    def get_post_params(self):
        if not self.post_data:
            return {}
        return _parse_query(self.post_data, '&', '=')

    def is_json_body(self):
        if not self.post_data:
            return False
        try:
            from json import loads
            obj = loads(self.post_data)
            return isinstance(obj, (dict, list))
        except (ValueError, TypeError):
            return False

    def content_type(self):
        if self.is_json_body():
            return 'application/json'
        if self.post_data:
            return 'application/x-www-form-urlencoded; charset=utf-8'
        return ''


def _parse_query(query, sep, kv_sep):
    params = {}
    if not query:
        return params
    for part in query.split(sep):
        if kv_sep in part:
            key, value = part.split(kv_sep, 1)
            params[key] = value
    return params

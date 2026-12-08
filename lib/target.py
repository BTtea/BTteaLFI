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

    def auto_inject_points(self, http_method, specify_params=None, skip_params=None):
        """Generate (param_name, parts, 0) tuples by placing '*' on each param value.

        When no '*' markers are present, iterate over every parameter and
        yield the split parts as if the user had placed '*' after each
        parameter value one at a time — the same behaviour sqlmap uses.

        Supports both key=value query strings and JSON request bodies.

        Args:
            http_method: 'GET' or 'POST'
            specify_params: list of param names to test (None = all)
            skip_params: list of param names to skip

        Yields:
            (param_name, parts_list, injection_index)
        """
        if http_method == 'GET':
            raw = self.parsed_url.full_url
            query = self.parsed_url.query
        else:
            raw = self.post_data
            query = self.post_data

        if not query:
            return

        # JSON body handling
        if http_method == 'POST' and self.is_json_body():
            yield from _auto_inject_json(query, specify_params, skip_params)
            return

        params = _parse_query(query, '&', '=')
        for param_name in params:
            if specify_params and param_name not in specify_params:
                continue
            if skip_params and param_name in skip_params:
                continue

            marked = _mark_param(query, param_name)
            if http_method == 'GET':
                marked_full = raw.replace(query, marked)
            else:
                marked_full = marked

            parts = marked_full.split('*')
            yield (param_name, parts, 0)


def _auto_inject_json(json_str, specify_params=None, skip_params=None):
    """Iterate over JSON string values and yield injection points.

    Supports nested objects with dot-notation keys (e.g. "user.name").
    """
    from json import loads, dumps

    obj = loads(json_str)

    for key_path, str_value in _flatten_json(obj):
        if specify_params and key_path not in specify_params:
            continue
        if skip_params and key_path in skip_params:
            continue

        marked = _mark_json_value(json_str, obj, key_path)
        parts = marked.split('*')
        yield (key_path, parts, 0)


def _flatten_json(obj, prefix=''):
    """Yield (dotted_key, value) for every string value in a JSON object."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            full_key = f'{prefix}.{key}' if prefix else key
            if isinstance(value, str):
                yield (full_key, value)
            elif isinstance(value, dict):
                yield from _flatten_json(value, full_key)
            elif isinstance(value, list):
                for i, item in enumerate(value):
                    indexed_key = f'{full_key}[{i}]'
                    if isinstance(item, str):
                        yield (indexed_key, item)
                    elif isinstance(item, dict):
                        yield from _flatten_json(item, indexed_key)


def _mark_json_value(json_str, obj, key_path):
    """Place '*' after a specific value in a JSON string, located by key_path."""
    from json import loads, dumps
    import re

    # Navigate to the target value
    keys = _parse_key_path(key_path)
    target = obj
    for k in keys[:-1]:
        target = target[k]
    last_key = keys[-1]
    original_value = target[last_key]

    # Reconstruct the JSON with '*' appended to the target value
    target[last_key] = f'{original_value}*'
    marked = dumps(obj, ensure_ascii=False, separators=(',', ':'))

    # Restore original
    target[last_key] = original_value

    # Match the original JSON style (spaces after : and ,)
    if ': ' in json_str or ', ' in json_str:
        marked = dumps(obj, ensure_ascii=False)
        target[last_key] = f'{original_value}*'
        marked = dumps(obj, ensure_ascii=False)
        target[last_key] = original_value

    return marked


def _parse_key_path(key_path):
    """Parse 'user.address[0].city' into ['user', 'address', 0, 'city']."""
    import re
    parts = []
    for segment in key_path.split('.'):
        match = re.match(r'^(.+?)\[(\d+)\]$', segment)
        if match:
            parts.append(match.group(1))
            parts.append(int(match.group(2)))
        else:
            parts.append(segment)
    return parts


def _parse_query(query, sep, kv_sep):
    params = {}
    if not query:
        return params
    for part in query.split(sep):
        if kv_sep in part:
            key, value = part.split(kv_sep, 1)
            params[key] = value
    return params


def _mark_param(query, target_param):
    """Place '*' at the end of a specific parameter's value in a query string."""
    pairs = query.split('&')
    result = []
    for pair in pairs:
        if '=' in pair:
            key, value = pair.split('=', 1)
            if key == target_param:
                result.append(f'{key}={value}*')
            else:
                result.append(pair)
        else:
            result.append(pair)
    return '&'.join(result)

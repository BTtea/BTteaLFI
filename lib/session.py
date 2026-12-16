# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import hashlib
import json
import os

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAVES_DIR = os.path.join(_BASE_DIR, '.saves')


def session_key(target):
    """Build a unique key from domain + path + parameter names."""
    parsed = target.parsed_url
    parts = [parsed.domain, parsed.uri]
    parts.extend(sorted(target.get_query_params().keys()))
    parts.extend(
        f'POST:{k}' for k in sorted(target.get_post_params().keys()))
    digest = hashlib.md5('|'.join(parts).encode()).hexdigest()[:10]
    return parsed.domain, digest


def get_session_path(domain, digest):
    return os.path.join(SAVES_DIR, domain, f'{digest}.json')


def load_session(domain, digest):
    path = get_session_path(domain, digest)
    if os.path.isfile(path):
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    return None


def save_session(domain, digest, result):
    dir_path = os.path.join(SAVES_DIR, domain)
    os.makedirs(dir_path, exist_ok=True)
    path = get_session_path(domain, digest)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(result, f, ensure_ascii=False, indent=4)


def flush_session(domain, digest=None):
    if digest:
        path = get_session_path(domain, digest)
        if os.path.isfile(path):
            os.remove(path)
    else:
        dir_path = os.path.join(SAVES_DIR, domain)
        if os.path.isdir(dir_path):
            for f in os.listdir(dir_path):
                if f.endswith('.json'):
                    os.remove(os.path.join(dir_path, f))

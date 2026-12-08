# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import json
import os


SAVES_DIR = '.saves'


def get_session_path(domain):
    return os.path.join(SAVES_DIR, domain, f'{domain}.json')


def load_session(domain):
    path = get_session_path(domain)
    if os.path.isfile(path):
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    return None


def save_session(domain, result):
    dir_path = os.path.join(SAVES_DIR, domain)
    os.makedirs(dir_path, exist_ok=True)
    path = get_session_path(domain)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(result, f, ensure_ascii=False, indent=4)


def flush_session(domain):
    path = get_session_path(domain)
    if os.path.isfile(path):
        os.remove(path)

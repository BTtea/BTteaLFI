# BTteaLFI
# Copyright (C) 2024-2027 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import json
import os
from pathlib import Path

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class PayloadEntry:
    """A single payload to test."""

    def __init__(self, path, content, message, level, versions=None):
        self.path = path
        self.content = content
        self.message = message
        self.level = level
        self.versions = versions or []


def load_payloads(os_filter='all', backend_filter='all', level=1):
    """Load and filter payloads from JSON files.

    Args:
        os_filter: 'all', 'linux', or 'windows'
        backend_filter: 'all', 'php', 'aspx', 'jsp' (always lowercase)
        level: testing level (1-3)

    Yields:
        (os_name, path_type, PayloadEntry) tuples
    """
    payload_dir = Path(_BASE_DIR) / 'data' / 'payloads'
    for payload_file in sorted(payload_dir.iterdir()):
        if not payload_file.suffix == '.json':
            continue

        os_name = payload_file.stem  # 'linux' or 'windows'
        if os_filter != 'all' and os_name != os_filter:
            continue

        with open(payload_file, 'r', encoding='utf-8') as f:
            data = json.load(f)

        for path_type in ('absolute_path', 'relative_path'):
            if path_type not in data:
                continue

            for backend_key, backend_data in data[path_type].items():
                # Filter by backend technology
                if backend_filter != 'all' and backend_key not in ('all', backend_filter):
                    continue

                versions = backend_data.get('version', [])
                entries = backend_data.get('data', [])

                for entry in entries:
                    if entry['level'] > level:
                        continue

                    if versions:
                        for ver in versions:
                            yield os_name, path_type, PayloadEntry(
                                path=entry['path'].format(ver),
                                content=entry['content'],
                                message=entry['message'].format(ver),
                                level=entry['level'],
                                versions=[ver],
                            )
                    else:
                        yield os_name, path_type, PayloadEntry(
                            path=entry['path'],
                            content=entry['content'],
                            message=entry['message'],
                            level=entry['level'],
                        )

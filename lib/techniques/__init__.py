# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

from lib.techniques.absolute_path import AbsolutePathTechnique
from lib.techniques.relative_path import RelativePathTechnique
from lib.techniques.php_filter import PhpFilterTechnique
from lib.techniques.suffix_truncation import SuffixTruncationTechnique
from lib.techniques.wrapper import WrapperTechnique
from lib.techniques.rfi import RfiTechnique
from lib.techniques.ssrf import SsrfTechnique
from lib.techniques.race_condition import RaceConditionTechnique
from lib.techniques.session_upload import SessionUploadTechnique
from lib.techniques.pearcmd import PearcmdTechnique
from lib.techniques.php_cgi import PhpCgiTechnique
from lib.techniques.gopher import GopherTechnique

TECHNIQUE_REGISTRY = {
    'AP': AbsolutePathTechnique,
    'RP': RelativePathTechnique,
    'PHP_F': PhpFilterTechnique,
    'ST': SuffixTruncationTechnique,
    'WRAP': WrapperTechnique,
    'RFI': RfiTechnique,
    'SSRF': SsrfTechnique,
    'GOPHER': GopherTechnique,
    'RC': RaceConditionTechnique,
    'SUP': SessionUploadTechnique,
    'PEAR': PearcmdTechnique,
    'CGI': PhpCgiTechnique,
}

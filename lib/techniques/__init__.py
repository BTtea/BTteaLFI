# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

from lib.techniques.absolute_path import AbsolutePathTechnique
from lib.techniques.relative_path import RelativePathTechnique
from lib.techniques.php_filter import PhpFilterTechnique

TECHNIQUE_REGISTRY = {
    'AP': AbsolutePathTechnique,
    'RP': RelativePathTechnique,
    'PHP_F': PhpFilterTechnique,
}

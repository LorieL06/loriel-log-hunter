"""Allow ``python -m log_hunter``."""

import sys

from .cli import main

sys.exit(main())

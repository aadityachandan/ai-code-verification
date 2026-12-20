"""Backwards-compatible entry point: `python app.py ...` == `aiverify ...`."""

import sys

from aiverify.cli import *  # noqa: F401,F403
from aiverify.cli import main

if __name__ == "__main__":
    sys.exit(main())

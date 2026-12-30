"""Runs the real Keeper worker against the stand-in server.

Usage: worker.py STATE_FILE -I -m kred_keeper_worker FD
"""

import sys
from pathlib import Path

import fake_keeper

fake_keeper.install(Path(sys.argv[1]))
sys.argv = [sys.argv[0], sys.argv[-1]]

from kred_keeper_worker.__main__ import main  # noqa: E402

sys.exit(main())

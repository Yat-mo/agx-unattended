"""Version metadata for the agx-unattended fork."""

from __future__ import annotations

FORK_NAME = "agx-unattended"
__version__ = "0.2.0"


def format_version() -> str:
    return f"{FORK_NAME} {__version__}"

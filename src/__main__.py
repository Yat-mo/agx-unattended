#!/usr/bin/env python3
"""Single-file executable archive entrypoint for agx (PEP 441 zipapp)."""

from __future__ import annotations

import agx_cli


def _entry() -> int:
    return agx_cli.main()


if __name__ == "__main__":
    raise SystemExit(_entry())

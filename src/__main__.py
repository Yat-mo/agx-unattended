#!/usr/bin/env python3
"""Single-file executable archive entrypoint for agx (PEP 441 zipapp)."""

from __future__ import annotations

import sys

import agx_cli
from version import format_version


def _entry(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv in (["--version"], ["-V"], ["version"]):
        print(format_version())
        return 0
    if raw_argv and raw_argv[0] == "doctor":
        import doctor

        return doctor.main(raw_argv[1:])
    if raw_argv and raw_argv[0] == "stats":
        import ops_telemetry

        return ops_telemetry.main_stats(raw_argv[1:])
    if raw_argv and raw_argv[0] == "results":
        import ops_telemetry

        return ops_telemetry.main_results(raw_argv[1:])
    if raw_argv and raw_argv[0] == "retry-quota":
        import ops_telemetry

        return ops_telemetry.main_retry_quota(raw_argv[1:])
    if raw_argv and raw_argv[0] == "pool":
        import ops_telemetry

        return ops_telemetry.main_pool(raw_argv[1:])
    return agx_cli.main(raw_argv)


if __name__ == "__main__":
    raise SystemExit(_entry())

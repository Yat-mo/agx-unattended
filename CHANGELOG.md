# Changelog

All notable changes to the `agx-unattended` fork are documented here.

## 0.2.0 (2026-12-15)

### Fixed
- Detect quota errors across nested GraphQL/Bard error shapes via shared `QUOTA_ERROR_CODES`.
- Prevent `agx_task_prepare` (`pool_prime=True`) from draining existing session pool entries.
- Harden macOS task completion notifications using argv-passed AppleScript arguments and exit-code checking.
- Land and notify failed tasks consistently across worker exceptions and dead-worker reconciliation.

### Added
- `scripts/pack.py --check` repack guard to verify `MODULES` completeness and bundled `bin/agx` / `bin/agx.sh` freshness.
- Fork version metadata (`src/version.py`) and `--version` / `version` CLI entrypoint.
- GitHub Actions CI workflow running offline unit tests and the repack guard.
- Mid-chain cookie/state hot reload and in-memory `auto_confirm` cap guard in `mcp_server.py` worker loop.
- `agx doctor` health-check CLI (`src/doctor.py`) and cookie staleness reporting in `agx_auth_status`.
- Structured JSONL task telemetry (`events.jsonl`), `agx stats`, `agx results prune`, `agx retry-quota`, and `agx pool warm` (`src/ops_telemetry.py`).
- Opt-in quota `authuser` failover via `AGX_FALLBACK_AUTHUSERS` / `auth.fallback_authusers`.
- Table-driven regression tests for nested quota error shapes, cookie reload, doctor, telemetry, and failover.

## 0.1.0 (2026-12-14)

### Added
- Unattended MCP task switches (`auto_confirm`, `inline_local_files`, `project_dir`, `agx_task_prepare`, `result_path`, `quota_limited`, session pool reuse, completion notifications).

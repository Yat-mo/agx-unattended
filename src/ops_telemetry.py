"""Structured JSONL task telemetry (`agx stats`) and results retention (`agx results prune`)."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import agx_cli as ga

DEFAULT_STATS_DAYS = 7
DEFAULT_RETENTION_DAYS = 90


def _base_dir(override: Path | None = None) -> Path:
    return override if override is not None else ga.BASE_DIR


def events_log_path(base_dir: Path | None = None) -> Path:
    return _base_dir(base_dir) / "events.jsonl"


def results_dir_path(base_dir: Path | None = None) -> Path:
    return _base_dir(base_dir) / "results"


def record_task_event(
    task: dict[str, Any],
    *,
    base_dir: Path | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Append a non-secret JSONL summary record for a terminal task."""
    now = time.time() if now_ts is None else float(now_ts)
    pending = task.get("pending_request") if isinstance(task.get("pending_request"), dict) else {}
    started = task.get("round_started_ts") or task.get("created_ts")
    duration_sec: float | None = None
    if isinstance(started, (int, float)) and started > 0 and now >= float(started):
        duration_sec = round(now - float(started), 2)

    record = {
        "ts": datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ts_epoch": round(now, 3),
        "event": "task_terminal",
        "task_id": str(task.get("task_id") or ""),
        "status": str(task.get("status") or "unknown"),
        "model": str(pending.get("model") or task.get("model") or ""),
        "duration_sec": duration_sec,
        "quota_limited": bool(task.get("quota_limited")),
        "pool_conv_reused": bool(task.get("pool_conv_reused")),
        "pool_prime": bool(pending.get("pool_prime")),
        "approvals_auto_count": len(task.get("approvals_auto") or []),
    }

    path = events_log_path(base_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False) + "\n"
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
    return record


def compute_stats(
    *,
    days: float = DEFAULT_STATS_DAYS,
    base_dir: Path | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    path = events_log_path(base_dir)
    now = time.time() if now_ts is None else float(now_ts)
    cutoff = 0.0 if days <= 0 else now - (float(days) * 86400.0)

    records: list[dict[str, Any]] = []
    if path.is_file():
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            ts_epoch = float(obj.get("ts_epoch") or 0.0)
            if cutoff > 0 and ts_epoch < cutoff:
                continue
            records.append(obj)

    total = len(records)
    by_status: dict[str, int] = {}
    by_model: dict[str, int] = {}
    durations: list[float] = []
    quota_limited = 0
    pool_reused = 0
    auto_approvals_total = 0

    for r in records:
        st = str(r.get("status") or "unknown")
        by_status[st] = by_status.get(st, 0) + 1
        mdl = str(r.get("model") or "(default)")
        by_model[mdl] = by_model.get(mdl, 0) + 1
        if r.get("quota_limited"):
            quota_limited += 1
        if r.get("pool_conv_reused"):
            pool_reused += 1
        auto_approvals_total += int(r.get("approvals_auto_count") or 0)
        dur = r.get("duration_sec")
        if isinstance(dur, (int, float)) and dur >= 0:
            durations.append(float(dur))

    completed = by_status.get("completed", 0)
    failed = by_status.get("failed", 0)
    success_rate = round((completed / total) * 100.0, 1) if total else 0.0
    avg_duration = round(sum(durations) / len(durations), 2) if durations else None

    return {
        "days": days,
        "events_path": str(path),
        "total": total,
        "completed": completed,
        "failed": failed,
        "success_rate_pct": success_rate,
        "quota_limited": quota_limited,
        "pool_reused": pool_reused,
        "auto_approvals_total": auto_approvals_total,
        "avg_duration_sec": avg_duration,
        "by_status": by_status,
        "by_model": by_model,
    }


def prune_results(
    *,
    days: float = DEFAULT_RETENTION_DAYS,
    dry_run: bool = False,
    base_dir: Path | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    rdir = results_dir_path(base_dir)
    now = time.time() if now_ts is None else float(now_ts)
    cutoff = now - (max(0.0, float(days)) * 86400.0)

    scanned = 0
    matched: list[dict[str, Any]] = []
    reclaimed_bytes = 0

    if rdir.is_dir():
        for p in sorted(rdir.iterdir()):
            if not p.is_file() or p.suffix.lower() != ".md":
                continue
            scanned += 1
            st = p.stat()
            if st.st_mtime < cutoff:
                reclaimed_bytes += st.st_size
                matched.append({"name": p.name, "bytes": st.st_size})
                if not dry_run:
                    try:
                        p.unlink()
                    except OSError:
                        pass

    return {
        "results_dir": str(rdir),
        "retention_days": days,
        "dry_run": dry_run,
        "scanned": scanned,
        "pruned_count": len(matched),
        "reclaimed_bytes": reclaimed_bytes,
        "pruned_files": [m["name"] for m in matched],
    }


def main_stats(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agx stats", description="汇总本地 MCP 任务的执行统计（基于 events.jsonl）。")
    parser.add_argument("--days", type=float, default=DEFAULT_STATS_DAYS, help="统计最近 N 天（0 表示全部，默认 7）")
    parser.add_argument("--json", action="store_true", dest="as_json", help="以 JSON 输出")
    args = parser.parse_args(argv)

    data = compute_stats(days=args.days)
    if args.as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        span = f"最近 {args.days:g} 天" if args.days > 0 else "全部历史"
        avg_s = f"{data['avg_duration_sec']}s" if data["avg_duration_sec"] is not None else "n/a"
        print(f"agx stats ({span})")
        print(f"  任务总数   : {data['total']} (成功 {data['completed']}, 失败 {data['failed']}, 成功率 {data['success_rate_pct']}%)")
        print(f"  平均耗时   : {avg_s}")
        print(f"  配额受限   : {data['quota_limited']} | 池复用: {data['pool_reused']} | 自动放行: {data['auto_approvals_total']}")
        if data["by_model"]:
            models_str = ", ".join(f"{k}={v}" for k, v in sorted(data["by_model"].items()))
            print(f"  模型分布   : {models_str}")
    return 0


def main_results(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agx results", description="管理落盘的任务结果文件。")
    sub = parser.add_subparsers(dest="action", required=True)
    p_prune = sub.add_parser("prune", help="清理超过保留天数的结果 Markdown 文件")
    default_days = float(os.environ.get("AGX_RESULTS_RETENTION_DAYS") or DEFAULT_RETENTION_DAYS)
    p_prune.add_argument("--days", type=float, default=default_days, help=f"保留最近 N 天（默认 {int(default_days)}）")
    p_prune.add_argument("--dry-run", action="store_true", help="仅预览待清理文件，不实际删除")
    p_prune.add_argument("--json", action="store_true", dest="as_json", help="以 JSON 输出")
    args = parser.parse_args(argv)

    if args.action == "prune":
        res = prune_results(days=args.days, dry_run=args.dry_run)
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            verb = "预计清理" if res["dry_run"] else "已清理"
            print(
                f"agx results prune: 扫描 {res['scanned']} 个，{verb} {res['pruned_count']} 个"
                f"（释放 {res['reclaimed_bytes'] / 1024:.1f} KB，阈值 > {res['retention_days']:g} 天）"
            )
        return 0
    return 1



def retry_quota_tasks(
    *,
    max_tasks: int = 5,
    dry_run: bool = False,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Find failed quota_limited tasks not yet retried and optionally re-submit them."""
    import mcp_server as ms

    tasks_dir = _base_dir(base_dir) / "mcp_tasks"
    candidates: list[dict[str, Any]] = []
    if tasks_dir.is_dir():
        for p in sorted(tasks_dir.glob("gt_*.json")):
            try:
                t = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(t, dict):
                continue
            if t.get("status") != "failed" or not t.get("quota_limited"):
                continue
            if t.get("quota_retried_to"):
                continue
            pending = t.get("pending_request") if isinstance(t.get("pending_request"), dict) else {}
            if not str(pending.get("prompt") or "").strip():
                continue
            candidates.append(t)

    selected = candidates[: max(0, int(max_tasks))]
    retried: list[dict[str, Any]] = []
    for old_task in selected:
        old_id = str(old_task.get("task_id") or "")
        pending = old_task.get("pending_request") or {}
        if dry_run:
            retried.append({"old_task_id": old_id, "new_task_id": None, "dry_run": True})
            continue
        start_args: dict[str, Any] = {
            "prompt": str(pending.get("prompt") or ""),
            "auto_confirm": bool(pending.get("auto_confirm")),
            "inline_local_files": bool(pending.get("inline_local_files")),
            "wait_seconds": 0,
        }
        for key in ("model", "effort", "transport", "feature_mode", "project_dir", "timeout"):
            if pending.get(key) not in (None, ""):
                start_args[key] = pending[key]
        started = ms._tool_task_start(start_args)
        new_id = str(started.get("task_id") or "")
        if new_id and old_id:
            with ms._task_flock(old_id):
                cur = ms._read_task_unlocked(old_id)
                if cur:
                    cur["quota_retried_to"] = new_id
                    cur["updated_at"] = ms._utc_now_iso()
                    ms._write_task_unlocked(old_id, cur)
        retried.append({"old_task_id": old_id, "new_task_id": new_id, "dry_run": False})

    return {
        "candidates_total": len(candidates),
        "retried_count": len(retried),
        "dry_run": dry_run,
        "retried": retried,
    }


def main_retry_quota(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agx retry-quota", description="重派因配额受限（quota_limited）失败且尚未重试的任务。")
    parser.add_argument("--max", type=int, default=5, dest="max_tasks", help="单次最多重派任务数（默认 5）")
    parser.add_argument("--dry-run", action="store_true", help="仅预览待重派任务，不实际提交")
    parser.add_argument("--json", action="store_true", dest="as_json", help="以 JSON 输出")
    args = parser.parse_args(argv)

    res = retry_quota_tasks(max_tasks=args.max_tasks, dry_run=args.dry_run)
    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        verb = "待重派" if res["dry_run"] else "已重派"
        print(f"agx retry-quota: 发现 {res['candidates_total']} 个配额受限任务，{verb} {res['retried_count']} 个")
        for item in res["retried"]:
            if item["dry_run"]:
                print(f"  - {item['old_task_id']} (dry-run)")
            else:
                print(f"  - {item['old_task_id']} -> {item['new_task_id']}")
    return 0


def main_pool(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agx pool", description="管理后台任务预热会话池。")
    sub = parser.add_subparsers(dest="action", required=True)
    p_warm = sub.add_parser("warm", help="预热 N 个空闲会话入池（等价于 MCP agx_task_prepare）")
    p_warm.add_argument("--count", type=int, default=1, help="预热数量（默认 1，上限受 MAX_POOL_SIZE 约束）")
    p_warm.add_argument("--json", action="store_true", dest="as_json", help="以 JSON 输出")
    args = parser.parse_args(argv)

    if args.action == "warm":
        import mcp_server as ms

        res = ms._tool_task_prepare({"count": args.count})
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"agx pool warm: 已派发 {len(res.get('prepared') or [])} 个预热任务（当前池大小 {res.get('pool_size', 0)}）")
        return 0
    return 1

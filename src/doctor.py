"""Health check (`agx doctor`) and cookie staleness helpers for agx-unattended."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import agx_cli as ga
import user_config as uc

DEFAULT_COOKIE_STALE_HOURS = 24.0
DEFAULT_MAGPIE_URL = "http://127.0.0.1:3425/v1/models"


def get_cookie_stale_hours(override: float | None = None) -> float:
    if override is not None:
        return max(0.1, float(override))
    raw = os.environ.get("AGX_COOKIE_STALE_HOURS", "").strip()
    if raw:
        try:
            return max(0.1, float(raw))
        except ValueError:
            pass
    return DEFAULT_COOKIE_STALE_HOURS


def cookie_staleness_info(
    cookie_path: Path | None = None,
    *,
    stale_hours: float | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Return non-secret age/staleness metadata for cookie.txt."""
    path = cookie_path or ga.COOKIE_FILE
    threshold = get_cookie_stale_hours(stale_hours)
    if not path.is_file():
        return {
            "exists": False,
            "age_hours": None,
            "stale": True,
            "stale_threshold_hours": threshold,
            "mode_octal": None,
            "permissions_ok": False,
        }
    st = path.stat()
    now = time.time() if now_ts is None else float(now_ts)
    age_hours = max(0.0, (now - st.st_mtime) / 3600.0)
    mode = st.st_mode & 0o777
    return {
        "exists": True,
        "age_hours": round(age_hours, 2),
        "stale": age_hours > threshold,
        "stale_threshold_hours": threshold,
        "mode_octal": f"{mode:04o}",
        "permissions_ok": (mode & 0o077) == 0,
    }


def _check_cookie(stale_hours: float) -> dict[str, Any]:
    path = ga.COOKIE_FILE
    info = cookie_staleness_info(path, stale_hours=stale_hours)
    if not info["exists"]:
        return {
            "name": "cookie",
            "status": "fail",
            "summary": f"Cookie 文件不存在: {path}",
            "detail": info,
        }
    cookie_str = ga.load_cookie()
    health = ga.check_cookie_health(ga.cookie_to_dict(cookie_str))
    detail = {
        **info,
        "total_keys": int(health.get("total_keys") or 0),
        "core_ok": bool(health.get("core_ok")),
        "signing_ok": bool(health.get("signing_ok")),
    }
    if not cookie_str.strip() or not detail["core_ok"]:
        return {
            "name": "cookie",
            "status": "fail",
            "summary": f"Cookie 缺少核心登录键 (keys={detail['total_keys']})",
            "detail": detail,
        }
    warnings: list[str] = []
    if info["stale"]:
        warnings.append(f"已 {info['age_hours']}h 未刷新（阈值 {info['stale_threshold_hours']}h，请检查 Dia/Cookie 桥）")
    if not info["permissions_ok"]:
        warnings.append(f"权限过宽 ({info['mode_octal']}，建议 chmod 600)")
    if warnings:
        return {
            "name": "cookie",
            "status": "warn",
            "summary": "；".join(warnings),
            "detail": detail,
        }
    return {
        "name": "cookie",
        "status": "ok",
        "summary": f"核心键正常 (keys={detail['total_keys']}, 更新于 {info['age_hours']}h 前)",
        "detail": detail,
    }


def _check_session_state() -> dict[str, Any]:
    state = ga.load_state()
    cfg = uc.load_effective_config()
    cfg_authuser = str(((cfg.get("auth") or {}).get("authuser")) if isinstance(cfg.get("auth"), dict) else "0")
    st_authuser = str(state.get("authuser", "0"))
    models = state.get("available_models") or []
    detail = {
        "state_file_exists": ga.STATE_FILE.is_file(),
        "logged_in": bool(state.get("logged_in")),
        "synced_at": state.get("synced_at") or "",
        "config_authuser": cfg_authuser,
        "state_authuser": st_authuser,
        "models_count": len(models) if isinstance(models, list) else 0,
    }
    if not detail["state_file_exists"] or not detail["logged_in"]:
        return {
            "name": "session_state",
            "status": "fail",
            "summary": "会话未同步或未登录，请运行 `agx sync`",
            "detail": detail,
        }
    if cfg_authuser != st_authuser:
        return {
            "name": "session_state",
            "status": "warn",
            "summary": f"config authuser={cfg_authuser} 与 session_state authuser={st_authuser} 不一致，建议重新 sync",
            "detail": detail,
        }
    return {
        "name": "session_state",
        "status": "ok",
        "summary": f"已登录 (authuser={st_authuser}, models={detail['models_count']})",
        "detail": detail,
    }


def _check_results_disk() -> dict[str, Any]:
    results_dir = uc.get_config_dir() / "results"
    if not results_dir.is_dir():
        return {
            "name": "results_disk",
            "status": "ok",
            "summary": "结果目录尚无落盘文件",
            "detail": {"dir": str(results_dir), "file_count": 0, "total_bytes": 0},
        }
    files = [p for p in results_dir.iterdir() if p.is_file()]
    total_bytes = sum(p.stat().st_size for p in files)
    detail = {"dir": str(results_dir), "file_count": len(files), "total_bytes": total_bytes}
    if len(files) > 500 or total_bytes > 100 * 1024 * 1024:
        return {
            "name": "results_disk",
            "status": "warn",
            "summary": f"结果文件较多 ({len(files)} 个, {total_bytes / (1024 * 1024):.1f} MB)，可运行 `agx results prune`",
            "detail": detail,
        }
    return {
        "name": "results_disk",
        "status": "ok",
        "summary": f"{len(files)} 个结果文件 ({total_bytes / 1024:.1f} KB)",
        "detail": detail,
    }


def _check_session_pool() -> dict[str, Any]:
    pool_path = uc.get_config_dir() / "task_pool.json"
    size = 0
    if pool_path.is_file():
        try:
            data = json.loads(pool_path.read_text(encoding="utf-8"))
            ids = data.get("conversation_ids") if isinstance(data, dict) else []
            if isinstance(ids, list):
                size = len(ids)
        except Exception:  # noqa: BLE001
            return {
                "name": "session_pool",
                "status": "warn",
                "summary": "会话池索引解析失败",
                "detail": {"path": str(pool_path), "pool_size": 0},
            }
    return {
        "name": "session_pool",
        "status": "ok",
        "summary": f"预热池可用会话数: {size}",
        "detail": {"path": str(pool_path), "pool_size": size},
    }


def _check_alma_mcp(alma_mcp_path: Path | None = None) -> dict[str, Any]:
    path = alma_mcp_path or (Path.home() / ".config" / "alma" / "mcp.json")
    if not path.is_file():
        return {
            "name": "alma_mcp",
            "status": "ok",
            "summary": "未检测到 Alma mcp.json（非 Alma 环境可忽略）",
            "detail": {"exists": False, "registered": False},
        }
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {
            "name": "alma_mcp",
            "status": "warn",
            "summary": "Alma mcp.json 解析失败",
            "detail": {"exists": True, "registered": False},
        }
    servers = data.get("mcpServers") if isinstance(data, dict) else {}
    entry = servers.get("agx") if isinstance(servers, dict) else None
    if not isinstance(entry, dict):
        return {
            "name": "alma_mcp",
            "status": "warn",
            "summary": "Alma mcp.json 中未注册 `agx` MCP Server",
            "detail": {"exists": True, "registered": False},
        }
    cmd = str(entry.get("command") or "")
    cmd_exists = bool(cmd and Path(cmd).exists()) if os.path.isabs(cmd) else bool(cmd)
    return {
        "name": "alma_mcp",
        "status": "ok" if cmd_exists else "warn",
        "summary": "Alma 已注册 `agx` MCP Server" if cmd_exists else f"Alma `agx` command 不存在: {cmd}",
        "detail": {"exists": True, "registered": True, "command_exists": cmd_exists},
    }


def _check_magpie(url: str) -> dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, method="GET")
    try:
        with opener.open(req, timeout=1.5) as resp:
            status = int(getattr(resp, "status", 200))
            return {
                "name": "magpie",
                "status": "ok" if 200 <= status < 400 else "warn",
                "summary": f"Magpie 可达 (HTTP {status})",
                "detail": {"url": url, "http_status": status},
            }
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {
            "name": "magpie",
            "status": "warn",
            "summary": f"Magpie 未响应 ({type(exc).__name__})",
            "detail": {"url": url, "reachable": False},
        }


def run_doctor(
    *,
    offline: bool = False,
    stale_hours: float | None = None,
    magpie_url: str | None = None,
    alma_mcp_path: Path | None = None,
) -> dict[str, Any]:
    threshold = get_cookie_stale_hours(stale_hours)
    checks = [
        _check_cookie(threshold),
        _check_session_state(),
        _check_results_disk(),
        _check_session_pool(),
        _check_alma_mcp(alma_mcp_path),
    ]
    if not offline and os.environ.get("AGX_DOCTOR_OFFLINE", "").strip() != "1":
        checks.append(_check_magpie(magpie_url or os.environ.get("AGX_MAGPIE_URL") or DEFAULT_MAGPIE_URL))

    statuses = {c["status"] for c in checks}
    overall = "fail" if "fail" in statuses else ("warn" if "warn" in statuses else "ok")
    return {
        "ok": overall != "fail",
        "overall": overall,
        "agx_home": str(uc.get_config_dir()),
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agx doctor", description="检查 agx 本地登录态、磁盘、MCP 注册与 Magpie 连通性。")
    parser.add_argument("--json", action="store_true", dest="as_json", help="以 JSON 格式输出诊断结果")
    parser.add_argument("--offline", action="store_true", help="离线模式（跳过本机 Magpie HTTP 探测）")
    parser.add_argument("--stale-hours", type=float, default=None, help="Cookie 过期告警阈值（小时，默认 24）")
    args = parser.parse_args(argv)

    report = run_doctor(offline=args.offline, stale_hours=args.stale_hours)
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        icon = {"ok": "[OK]", "warn": "[WARN]", "fail": "[FAIL]"}
        print(f"agx doctor ({report['overall'].upper()}) — AGX_HOME={report['agx_home']}")
        for c in report["checks"]:
            print(f"  {icon.get(c['status'], '[?]'):6s} {c['name']}: {c['summary']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Gemini Agent Stdio MCP Server 与脱离进程组持久化后台任务引擎。

核心设计：
- 零第三方依赖（仅 Python 3 标准库 + 同目录 agx_cli / interactive_support）。
- 严格遵循 MCP stdio JSON-RPC 2.0 换行分帧协议（stdout 仅输出 JSON-RPC 消息，零杂音）。
- 兼容长驻 MCP 客户端与短生命周期按需 stdio 调用器：
  每个异步任务均写入 0600 持久化账本并使用独立脱离会话（start_new_session=True）子进程执行，
  单次 stdio 进程退出后，后台 Worker 仍可稳定跑完长程 Carbon Deep Think 任务。
- 安全门禁：遇到 154 高危操作确认卡时任务默认强制进入 `needs_approval`，必须显式传
  `user_confirmed=true` 才允许提交决定，严禁 MCP 层静默代签；仅当调用方显式传入
  `auto_confirm=true` 时，Worker 才自动提交卡片的“允许”按钮并继续下一轮，且每次自动确认
  都登记到任务账本 `approvals_auto` 与任务日志（达到上限后回落为 needs_approval 人工门禁）。
- 本地文件隔离契约：MCP 层默认不解析、不自动内联提示词中的 `@file` 本地路径，
  防止远端网页内容通过间接提示词注入诱导读取本地源码外传；仅当调用方显式传入
  `inline_local_files=true` 时，才按任务 `project_dir` 解析并内联（仍拦截凭据文件、二进制与超限文件）。
"""

from __future__ import annotations

import datetime
import fcntl
import hashlib
import json
import os
import re
import select
import signal
import subprocess
import sys
import time
import traceback
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any, Iterator

import agx_cli as ga
import interactive_support as isup

SERVER_NAME = "agx-mcp"
SERVER_VERSION = "1.0.0"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

TASK_ID_RE = re.compile(r"^[a-z0-9_-]{8,64}$")
TASK_TTL_SECONDS = 7 * 86400
RELAY_TTL_SECONDS = 30 * 86400
MAX_TIMEOUT_SECONDS = 3600
MIN_TIMEOUT_SECONDS = 30
MAX_WAIT_SECONDS = 25.0
# auto_confirm 单任务最多自动放行 154 确认卡的次数；超过后回落为 needs_approval 人工门禁。
MAX_AUTO_APPROVALS_PER_TASK = 10
# 终态落盘与通知：needs_approval 是可续跑的暂停态，不落盘、不通知。
TERMINAL_LAND_STATUSES = ("completed", "needs_input", "failed")
# 额度/频控错误码（与 agx_cli.error_hint_for_code 共用同一组常量），命中时任务标记 quota_limited。
QUOTA_ERROR_CODES = ga.QUOTA_ERROR_CODES
# 会话预热池：上限、每条预热会话的启动提示。
MAX_POOL_SIZE = 8
MAX_POOL_PREPARE_COUNT = 5
POOL_PRIME_PROMPT = "（会话预热）请只回复 OK，不要调用任何工具或执行任何操作。"
MAX_RESULT_FILE_CHARS = 200_000
# inline_local_files 解析 @path 的基准目录路径层级上限。
MAX_INLINE_PROJECT_DIR_DEPTH = 64

_REDACT_KEYS = tuple(ga.GOOGLE_SESSION_COOKIE_KEYS) + ("X-Framework-XSRF-Token", "SNlM0e")
_SENSITIVE_TEXT_RE = re.compile(
    r"(?:" + "|".join(re.escape(k) for k in _REDACT_KEYS) + r")\s*[:=]\s*[^\s;\"',}]+",
    re.I,
)


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _redact_diagnostic(text: str) -> str:
    if not text:
        return ""
    return _SENSITIVE_TEXT_RE.sub("[REDACTED_CREDENTIAL]", text)


def _tasks_dir() -> Path:
    d = ga.BASE_DIR / "mcp_tasks"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


_SAFE_SESSION_KEY_RE = re.compile(r"^[a-zA-Z0-9_-]{1,80}$")


def _relays_dir() -> Path:
    d = ga.BASE_DIR / "mcp_relays"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def normalize_relay_session_key(raw_key: str) -> str:
    cleaned = str(raw_key or "").strip()
    if not cleaned:
        return "default"
    if _SAFE_SESSION_KEY_RE.fullmatch(cleaned):
        return cleaned.lower()
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:32]
    return f"s_{digest}"


def _relay_json_path(session_key: str) -> Path:
    sk = normalize_relay_session_key(session_key)
    return _relays_dir() / f"{sk}.json"


def _relay_lock_path(session_key: str) -> Path:
    sk = normalize_relay_session_key(session_key)
    return _relays_dir() / f"{sk}.lock"


@contextmanager
def _relay_flock(session_key: str) -> Iterator[str]:
    sk = normalize_relay_session_key(session_key)
    lp = _relay_lock_path(sk)
    fd = os.open(str(lp), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.chmod(lp, 0o600)
    except OSError:
        pass
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield sk
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _read_relay_unlocked(session_key: str) -> dict[str, Any]:
    sk = normalize_relay_session_key(session_key)
    p = _relay_json_path(sk)
    if p.is_file():
        try:
            loaded = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                loaded.setdefault("session_key", sk)
                return loaded
        except Exception:  # noqa: BLE001
            pass
    return {
        "session_key": sk,
        "relay_enabled": False,
        "model": "",
        "effort": "",
        "feature_mode": "",
        "transport": "",
        "conversation_id": "",
        "parent_request_id": "",
        "parent_response_id": "",
        "last_task_id": "",
        "subagent_id": "",
        "turn_count": 0,
        "updated_at": "",
    }


def _write_relay_unlocked(session_key: str, data: dict[str, Any]) -> None:
    sk = normalize_relay_session_key(session_key)
    p = _relay_json_path(sk)
    data["session_key"] = sk
    data["updated_at"] = _utc_now_iso()
    tmp = p.with_name(f".{p.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:6]}")
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def _apply_task_to_relay_unlocked(rel: dict[str, Any], task: dict[str, Any]) -> bool:
    """将已完成或挂起任务的远端会话坐标幂等合并进已持锁的转发账本。"""
    r_gen = str(task.get("relay_generation") or "").strip()
    if r_gen and rel.get("context_generation") and rel.get("context_generation") != r_gen:
        return False
    tid = str(task.get("task_id") or "")
    t_status = str(task.get("status") or "")
    rounds_len = len(task.get("rounds") or [])
    marker = f"{tid}:{rounds_len}:{t_status}" if tid else ""
    changed = False
    if task.get("conversation_id") and rel.get("conversation_id") != str(task["conversation_id"]):
        rel["conversation_id"] = str(task["conversation_id"])
        changed = True
    if task.get("parent_request_id") and rel.get("parent_request_id") != str(task["parent_request_id"]):
        rel["parent_request_id"] = str(task["parent_request_id"])
        changed = True
    if task.get("parent_response_id") and rel.get("parent_response_id") != str(task["parent_response_id"]):
        rel["parent_response_id"] = str(task["parent_response_id"])
        changed = True
    if task.get("model_actual") and rel.get("last_model_actual") != str(task["model_actual"]):
        rel["last_model_actual"] = str(task["model_actual"])
        changed = True
    if marker and rel.get("last_synced_marker") != marker and t_status in ("completed", "needs_input", "needs_approval"):
        rel["turn_count"] = int(rel.get("turn_count") or 0) + 1
        rel["last_synced_marker"] = marker
        changed = True
    return changed


def _sync_relay_from_completed_task(task: dict[str, Any]) -> None:
    """后台 Worker 或同步等待收敛后，幂等地将最新远端会话坐标写回宿主转发会话账本。"""
    r_key = str(task.get("relay_session_key") or "").strip()
    if not r_key:
        return
    with _relay_flock(r_key) as sk:
        rel = _read_relay_unlocked(sk)
        if _apply_task_to_relay_unlocked(rel, task):
            _write_relay_unlocked(sk, rel)


def _validate_task_id(task_id: str) -> str:
    tid = str(task_id or "").strip()
    if not TASK_ID_RE.fullmatch(tid):
        raise ValueError("无效的 task_id（仅允许 8-64 位小写字母、数字、下划线或连字符）。")
    return tid


def _task_json_path(task_id: str) -> Path:
    tid = _validate_task_id(task_id)
    return _tasks_dir() / f"{tid}.json"


def _task_lock_path(task_id: str) -> Path:
    tid = _validate_task_id(task_id)
    return _tasks_dir() / f"{tid}.lock"


def _task_log_path(task_id: str) -> Path:
    tid = _validate_task_id(task_id)
    return _tasks_dir() / f"{tid}.worker.log"


@contextmanager
def _task_flock(task_id: str) -> Iterator[None]:
    lp = _task_lock_path(task_id)
    fd = os.open(str(lp), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.chmod(lp, 0o600)
    except OSError:
        pass
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _read_task_unlocked(task_id: str) -> dict[str, Any] | None:
    p = _task_json_path(task_id)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _write_task_unlocked(task_id: str, data: dict[str, Any]) -> None:
    p = _task_json_path(task_id)
    tmp = p.with_name(f".{p.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:6]}")
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def _is_expected_worker_alive(pid: int, task_id: str) -> bool:
    """校验 PID 存活且命令行确实对应当前 task_id 的 _mcp-worker（防止 OS PID 复用误判/误杀）。"""
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return False
    except OSError:
        return False
    try:
        proc = subprocess.run(
            ["ps", "-p", str(pid), "-o", "command="],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        cmd = (proc.stdout or "").strip()
        return ("_mcp-worker" in cmd) and (task_id in cmd)
    except Exception:  # noqa: BLE001
        return False


def _reconcile_task_unlocked(task_id: str, task: dict[str, Any]) -> dict[str, Any]:
    """检测僵死或已异常退出的 Worker，将悬挂 running 状态收敛为 failed。"""
    if task.get("status") != "running":
        return task
    pid = int(task.get("worker_pid") or 0)
    started_ts = float(task.get("round_started_ts") or 0.0)
    # 给刚拉起的子进程短暂宽限期（2 秒），避免 spawn 瞬间误判
    if pid > 1 and _is_expected_worker_alive(pid, task_id):
        return task
    if started_ts > 0 and (time.time() - started_ts) < 2.0:
        return task
    tail = ""
    log_p = _task_log_path(task_id)
    if log_p.is_file():
        try:
            tail = _redact_diagnostic(log_p.read_text(encoding="utf-8", errors="replace")[-500:].strip())
        except OSError:
            pass
    task["status"] = "failed"
    task["worker_pid"] = 0
    task["updated_at"] = _utc_now_iso()
    err_msg = "后台 Worker 进程已非正常退出。" + (f" 诊断日志: {tail}" if tail else "")
    errs = list(task.get("errors") or [])
    if err_msg not in errs:
        errs.append(err_msg)
    task["errors"] = errs
    _land_and_notify(task)
    _write_task_unlocked(task_id, task)
    return task


def _cleanup_expired_relays() -> None:
    """清理超过 30 天未活跃的转发会话账本及配对锁文件。"""
    now = time.time()
    try:
        rd = _relays_dir()
    except OSError:
        return
    for p in rd.glob("*.json"):
        try:
            if (now - p.stat().st_mtime) < RELAY_TTL_SECONDS:
                continue
            sk = p.stem
            if not _SAFE_SESSION_KEY_RE.fullmatch(sk):
                continue
            with _relay_flock(sk):
                if p.exists() and (now - p.stat().st_mtime) >= RELAY_TTL_SECONDS:
                    p.unlink(missing_ok=True)
                    _relay_lock_path(sk).unlink(missing_ok=True)
        except OSError:
            continue


def _cleanup_expired_tasks() -> None:
    """清理超过 7 天的已结束历史任务账本与超过 30 天的过期转发会话账本。"""
    _cleanup_expired_relays()
    now = time.time()
    try:
        d = _tasks_dir()
    except OSError:
        return
    for p in d.glob("*.json"):
        try:
            st = p.stat()
            if (now - st.st_mtime) < TASK_TTL_SECONDS:
                continue
            tid = p.stem
            if not TASK_ID_RE.fullmatch(tid):
                continue
            with _task_flock(tid):
                data = _read_task_unlocked(tid)
                if data and data.get("status") == "running":
                    if _is_expected_worker_alive(int(data.get("worker_pid") or 0), tid):
                        continue
                for target in (_task_json_path(tid), _task_log_path(tid), _task_lock_path(tid)):
                    try:
                        target.unlink(missing_ok=True)
                    except OSError:
                        pass
        except OSError:
            continue


def _spawn_detached_worker(task_id: str, worker_token: str) -> int:
    """以 start_new_session=True 脱离当前进程组启动独立后台 Worker，不受父 stdio 进程组退出影响。"""
    script_path = ga.get_self_entrypoint_path()
    log_p = _task_log_path(task_id)
    log_fd = os.open(str(log_p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.chmod(log_p, 0o600)
    except OSError:
        pass
    env = dict(os.environ)
    env["AGX_HOME"] = str(ga.BASE_DIR)
    try:
        proc = subprocess.Popen(
            [sys.executable, str(script_path), "_mcp-worker", task_id, worker_token],
            stdin=subprocess.DEVNULL,
            stdout=log_fd,
            stderr=log_fd,
            start_new_session=True,
            close_fds=True,
            env=env,
        )
        return int(proc.pid)
    finally:
        os.close(log_fd)


def _derive_terminal_status(ok: bool, prompts: list[dict[str, Any]], cancelled: bool) -> str:
    if cancelled:
        return "cancelled"
    if not ok:
        return "failed"
    if any(p.get("kind") == "action_card" for p in prompts):
        return "needs_approval"
    if any(p.get("kind") == "questionnaire" for p in prompts):
        return "needs_input"
    return "completed"


def _results_dir() -> Path:
    d = ga.BASE_DIR / "results"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _render_result_markdown(task: dict[str, Any]) -> str:
    req = task.get("pending_request") or {}
    lines = [
        f"# agx task {task.get('task_id', '')}",
        "",
        f"- 状态: {task.get('status', '')}",
        f"- 模型: {task.get('model_actual') or req.get('model') or ''}",
        f"- 开始: {task.get('created_at', '')}",
        f"- 结束: {task.get('updated_at', '')}",
        f"- 会话: {task.get('conversation_id') or ''}",
        "",
        "## 提示词",
        "",
        str(req.get("prompt") or ""),
        "",
        "## 回复",
        "",
        str(task.get("display_text") or task.get("text") or "")[:MAX_RESULT_FILE_CHARS],
    ]
    approvals = list(task.get("approvals_auto") or [])
    if approvals:
        lines += ["", "## 自动放行的确认卡", ""]
        lines += [f"- {a.get('at', '')} {a.get('title', '')} -> {a.get('choice', '')}" for a in approvals]
    errors = [e for e in (task.get("errors") or []) if e]
    if errors:
        lines += ["", "## 错误", ""] + [f"- {e}" for e in errors]
    return "\n".join(lines) + "\n"


def _land_task_result(task: dict[str, Any]) -> str:
    """把终态任务写成 results/<task_id>.md（0600），返回绝对路径；失败时返回空串且不影响任务状态。"""
    try:
        path = _results_dir() / f"{_validate_task_id(str(task.get('task_id') or ''))}.md"
        tmp = path.with_name(f"{path.name}.tmp_{os.getpid()}")
        tmp.write_text(_render_result_markdown(task), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(path)
        return str(path)
    except (OSError, ValueError):
        return ""


def _notify_task_done(task: dict[str, Any]) -> bool:
    """macOS 通知一次（AGX_NOTIFY=0 关闭；非 macOS 恒为 False）。

    正文与标题经 argv 传给 osascript，模型回复中的引号/反斜杠不会被拼进 AppleScript 源码
    （防止注入与语法错误）；检查 returncode，脚本执行失败时返回 False，调用方不会误以为已通知。
    """
    if sys.platform != "darwin" or os.environ.get("AGX_NOTIFY", "1").strip() == "0":
        return False
    try:
        status = str(task.get("status") or "")
        title = f"agx {status}"
        body = str(task.get("display_text") or task.get("text") or "")
        if not body.strip():
            errs = task.get("errors") or []
            body = "; ".join(str(e) for e in errs) if isinstance(errs, list) else str(errs)
            if status == "failed" and body:
                body = f"任务失败: {_redact_diagnostic(body)}"
        body = body[:180].replace("\n", " ")
        proc = subprocess.run(
            [
                "osascript",
                "-e", "on run argv",
                "-e", "display notification (item 1 of argv) with title (item 2 of argv)",
                "-e", "end run",
                body,
                title,
            ],
            timeout=5,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _get_fallback_authusers() -> list[str]:
    """Read optional fallback authuser slots from AGX_FALLBACK_AUTHUSERS or config auth.fallback_authusers."""
    raw_env = os.environ.get("AGX_FALLBACK_AUTHUSERS", "").strip()
    if raw_env:
        raw_items = [x.strip() for x in raw_env.split(",") if x.strip()]
    else:
        try:
            import user_config as _uc

            cfg = _uc.load_effective_config()
            auth_cfg = cfg.get("auth") if isinstance(cfg.get("auth"), dict) else {}
            fb = auth_cfg.get("fallback_authusers")
            raw_items = [str(x).strip() for x in fb if str(x).strip()] if isinstance(fb, list) else []
        except Exception:  # noqa: BLE001
            raw_items = []
    out: list[str] = []
    for item in raw_items:
        if item.isdigit() and item not in out:
            out.append(item)
    return out


def _try_quota_authuser_failover(
    current_state: dict[str, Any],
    tried_authusers: set[str],
    tid: str,
) -> tuple[dict[str, Any], str] | None:
    """Switch to the next untried fallback authuser slot via perform_sync when quota is hit."""
    cur_au = str(current_state.get("authuser", "0") or "0")
    tried_authusers.add(cur_au)
    candidates = [au for au in _get_fallback_authusers() if au not in tried_authusers]
    for cand in candidates:
        tried_authusers.add(cand)
        try:
            new_state = ga.perform_sync(allow_unauth=False, quiet=True, authuser_override=cand)
        except Exception as exc:  # noqa: BLE001
            _append_worker_log(tid, f"[quota] 尝试切换 authuser={cand} 同步失败: {_redact_diagnostic(str(exc))[:160]}")
            continue
        new_au = str(new_state.get("authuser", "") or "")
        if new_state.get("logged_in") and new_au and new_au != cur_au:
            _append_worker_log(tid, f"[quota] 槽位 {cur_au} 触发配额限制，已自动切换至 authuser={new_au} 重试")
            return new_state, new_au
    return None


def _land_and_notify(task: dict[str, Any]) -> None:
    """终态任务落盘 + 通知（调用方需已持有任务锁并写好终态字段）；单步失败静默降级，不向外抛出。"""
    try:
        task["result_path"] = _land_task_result(task)
    except Exception:  # noqa: BLE001
        pass
    try:
        if not task.get("notified") and _notify_task_done(task):
            task["notified"] = True
    except Exception:  # noqa: BLE001
        pass
    try:
        import ops_telemetry as _ops

        _ops.record_task_event(task)
    except Exception:  # noqa: BLE001
        pass


def _pool_file() -> Path:
    return ga.BASE_DIR / "task_pool.json"


@contextmanager
def _pool_flock() -> Iterator[None]:
    """会话池文件的进程间排他锁（与任务账本同一套 fcntl.flock 做法）。"""
    lock_path = _pool_file().with_name(".task_pool.lock")
    with open(lock_path, "a+", encoding="utf-8") as lh:
        fcntl.flock(lh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lh.fileno(), fcntl.LOCK_UN)


def _read_pool_unlocked() -> list[str]:
    try:
        data = json.loads(_pool_file().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [str(x) for x in data.get("conversation_ids", []) if isup.CONV_ID_RE.match(str(x))]


def _write_pool_unlocked(ids: list[str]) -> None:
    tmp = _pool_file().with_name(f".task_pool.tmp_{os.getpid()}")
    tmp.write_text(json.dumps({"conversation_ids": ids[-MAX_POOL_SIZE:]}, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(_pool_file())


def _pool_pop() -> str:
    """FIFO 取出一条预热会话 id；池空返回空串。"""
    with _pool_flock():
        ids = _read_pool_unlocked()
        if not ids:
            return ""
        _write_pool_unlocked(ids[1:])
        return ids[0]


def _pool_push(conv_id: str) -> None:
    if not isup.CONV_ID_RE.match(conv_id):
        return
    with _pool_flock():
        ids = _read_pool_unlocked()
        if conv_id not in ids:
            _write_pool_unlocked([*ids, conv_id])


def _pool_size() -> int:
    with _pool_flock():
        return len(_read_pool_unlocked())


def _is_quota_error(err: Any) -> bool:
    # 真实 Gemini Web 错误的 code 常藏在 details[].metadata.bard_error_code、
    # extensions[].status.details[] 或顶层 status 键，统一经 format_error_code 拆解。
    if not isinstance(err, dict):
        return False
    return ga.format_error_code(err) in QUOTA_ERROR_CODES


def _append_worker_log(task_id: str, line: str) -> None:
    """向任务 Worker 日志追加一行脱敏诊断（文件由 _spawn_detached_worker 创建，0600）。"""
    try:
        log_p = _task_log_path(task_id)
        if not log_p.exists():
            return
        with log_p.open("a", encoding="utf-8", errors="replace") as fh:
            fh.write(_redact_diagnostic(line).rstrip("\n") + "\n")
    except OSError:
        pass


def _pick_auto_confirm_choice(action_card: dict[str, Any]) -> str:
    """选取 154 确认卡的“允许”按钮提交值：优先 role=primary 且语义为放行的按钮，否则退回第一个 primary / 第一个按钮。"""
    options = [o for o in (action_card.get("options") or []) if isinstance(o, dict)]
    primary = [o for o in options if str(o.get("role") or "") == "primary"]
    allow_like = re.compile(r"^(允许|allow|permit|approve|confirm|yes|ok|好的|同意|run|继续|continue)$", re.I)

    def _value(o: dict[str, Any]) -> str:
        return str(o.get("value") or o.get("label") or "").strip()

    for o in primary:
        if allow_like.fullmatch(_value(o)) or allow_like.fullmatch(str(o.get("label") or "").strip()):
            return _value(o)
    if primary:
        return _value(primary[0])
    return _value(options[0]) if options else ""


def _resolve_inline_project_dir(raw_dir: Any) -> Path:
    """校验 inline_local_files 的 @path 基准目录：必须是已存在的真实目录，拒绝符号链接与过深路径。"""
    raw = str(raw_dir or "").strip()
    if not raw:
        return Path.cwd()
    cand = Path(raw).expanduser()
    if not cand.is_absolute():
        cand = (Path.cwd() / cand).resolve(strict=False)
    if len(cand.parts) > MAX_INLINE_PROJECT_DIR_DEPTH:
        raise ValueError("`project_dir` 路径层级过深。")
    if not cand.is_dir() or cand.is_symlink():
        raise ValueError(f"`project_dir` 必须是已存在的真实目录: {raw}")
    return cand.resolve()


def _expand_inline_local_files(prompt: str, project_dir: Path) -> tuple[str, list[dict[str, Any]]]:
    """inline_local_files=true 时按 project_dir 解析 @path 并内联（复用 CLI 的 expand_at_file_references：拦截凭据/二进制/超限）。"""
    expanded, attached = isup.expand_at_file_references(prompt, cwd=str(project_dir))
    return expanded, list(attached or [])


def run_detached_worker(task_id: str, worker_token: str) -> int:
    """独立后台 Worker 入口（由 `agx _mcp-worker <task_id> <token>` 调用）。"""
    tid = _validate_task_id(task_id)
    cancel_event = _make_sigterm_cancel_event()

    with _task_flock(tid):
        task = _read_task_unlocked(tid)
        if not task or task.get("worker_token") != worker_token:
            return 0
        req_cfg = dict(task.get("pending_request") or {})
        conv_id = str(task.get("conversation_id") or "")
        parent_req_id = str(task.get("parent_request_id") or "")
        parent_resp_id = str(task.get("parent_response_id") or "")
        task["worker_pid"] = os.getpid()
        task["updated_at"] = _utc_now_iso()
        _write_task_unlocked(tid, task)

    prompt_text = str(req_cfg.get("prompt") or "")
    if not prompt_text:
        with _task_flock(tid):
            t = _read_task_unlocked(tid)
            if t and t.get("worker_token") == worker_token:
                t["status"] = "failed"
                t["errors"] = ["任务提示词为空。"]
                t["worker_pid"] = 0
                t["updated_at"] = _utc_now_iso()
                _write_task_unlocked(tid, t)
        return 1

    last_flush_ts = 0.0
    live_thoughts: list[str] = []
    live_statuses: list[str] = []
    live_text = ""

    def _on_frame(snap: dict[str, Any], _raw: dict[str, Any]) -> None:
        nonlocal last_flush_ts, live_text
        changed = False
        for th in snap.get("thoughts") or []:
            s = str(th).strip()
            if s and s not in live_thoughts:
                live_thoughts.append(s)
                changed = True
        for st in snap.get("status_updates") or []:
            s = str(st).strip()
            if s and s not in live_statuses:
                live_statuses.append(s)
                changed = True
        if snap.get("text"):
            nt = str(snap["text"])
            if len(nt) >= len(live_text):
                live_text = nt
                changed = True
        now = time.monotonic()
        if changed and (now - last_flush_ts >= 1.0):
            last_flush_ts = now
            with _task_flock(tid):
                cur = _read_task_unlocked(tid)
                if cur and cur.get("worker_token") == worker_token and cur.get("status") == "running":
                    cur["live_thoughts"] = live_thoughts[-12:]
                    cur["live_statuses"] = live_statuses[-12:]
                    cur["live_text_preview"] = live_text[-1200:]
                    if snap.get("conversationId"):
                        cur["conversation_id"] = str(snap["conversationId"])
                    cur["updated_at"] = _utc_now_iso()
                    _write_task_unlocked(tid, cur)

    try:
        state, cookie_str = _load_auth_or_auto_refresh(sync_if_missing=True)
        if not state.get("logged_in"):
            raise RuntimeError("当前未登录 Gemini Agent，请先在终端运行 `agx login` 连接本机 Chrome 或导入 Cookie。")

        # 若指定了目标会话/URL/分享链接且尚无父坐标，先解析一次
        raw_conv_target = str(req_cfg.get("conversation_target") or "").strip()
        if raw_conv_target and not conv_id:
            resolved = isup.resolve_conversation_target(raw_conv_target, state, cookie_str, load_turns=True, history_limit=4)
            conv_id = str(resolved["conversation_id"])
            parent_req_id = str(resolved.get("parent_request_id") or "")
            parent_resp_id = str(resolved.get("parent_response_id") or "")
            with _task_flock(tid):
                cur = _read_task_unlocked(tid)
                if cur and cur.get("worker_token") == worker_token:
                    cur["conversation_id"] = conv_id
                    cur["parent_request_id"] = parent_req_id
                    cur["parent_response_id"] = parent_resp_id
                    cur["updated_at"] = _utc_now_iso()
                    _write_task_unlocked(tid, cur)

        # inline_local_files=true：按任务 project_dir 内联 @path（默认关闭，保持上游 @file 隔离契约）
        if bool(req_cfg.get("inline_local_files")):
            proj_dir = _resolve_inline_project_dir(req_cfg.get("project_dir"))
            prompt_text, attached_files = _expand_inline_local_files(prompt_text, proj_dir)
            if attached_files:
                with _task_flock(tid):
                    cur = _read_task_unlocked(tid)
                    if cur and cur.get("worker_token") == worker_token:
                        cur["inline_files"] = [
                            {"ref": x.get("ref") or "", "bytes": int(x.get("bytes") or 0)} for x in attached_files
                        ]
                        cur["updated_at"] = _utc_now_iso()
                        _write_task_unlocked(tid, cur)
                names = ", ".join(f"{x.get('ref')} ({x.get('bytes')}B)" for x in attached_files)
                _append_worker_log(tid, f"[inline] 已内联本地文件: {names}")

        turn_index = 0
        local_auto_approvals = 0
        tried_authusers: set[str] = {str(state.get("authuser", "0") or "0")}
        switched_authusers: list[str] = []
        while True:
            if turn_index > 0:
                try:
                    fresh_state, fresh_cookie = _load_auth_or_auto_refresh(sync_if_missing=False)
                    if fresh_state.get("logged_in") and fresh_cookie:
                        if fresh_cookie != cookie_str:
                            _append_worker_log(tid, "[auth] 续轮前检测到 Cookie 更新，已热切换新凭证")
                        cookie_str = fresh_cookie
                        if not switched_authusers or str(fresh_state.get("authuser", "")) == str(state.get("authuser", "")):
                            state = fresh_state
                except Exception as exc:  # noqa: BLE001
                    _append_worker_log(tid, f"[auth] 续轮前刷新凭证失败，继续沿用旧凭证: {_redact_diagnostic(str(exc))[:160]}")
            result = ga.stream_gemini_turn(
                prompt_text,
                state,
                cookie_str,
                model=req_cfg.get("model") or None,
                effort=req_cfg.get("effort") or None,
                transport=req_cfg.get("transport") or None,
                feature_mode=req_cfg.get("feature_mode") or None,
                conversation_id=conv_id,
                parent_request_id=parent_req_id,
                parent_response_id=parent_resp_id,
                timeout=int(req_cfg.get("timeout") or ga._get_effective_stream_timeout()),
                allow_unauth=False,
                persist_conversation=False,
                on_frame=_on_frame,
                cancel_event=cancel_event,
            )
            summary = result.get("summary") or {}
            prompts = list(summary.get("interactive_prompts") or [])
            cancelled = bool(result.get("cancelled") or cancel_event.is_set())
            ok = bool(result.get("ok")) and not cancelled

            # 配额受限时若配置了 fallback_authusers，尝试切换到下一个未尝试槽位并新开会话重试
            if not ok and not cancelled and any(_is_quota_error(e) for e in (summary.get("errors") or [])):
                failover = _try_quota_authuser_failover(state, tried_authusers, tid)
                if failover is not None:
                    state, new_au = failover
                    switched_authusers.append(new_au)
                    conv_id = ""
                    parent_req_id = ""
                    parent_resp_id = ""
                    with _task_flock(tid):
                        cur = _read_task_unlocked(tid)
                        if cur and cur.get("worker_token") == worker_token:
                            cur["switched_authusers"] = list(switched_authusers)
                            cur["conversation_id"] = ""
                            cur["parent_request_id"] = ""
                            cur["parent_response_id"] = ""
                            cur["updated_at"] = _utc_now_iso()
                            _write_task_unlocked(tid, cur)
                    turn_index += 1
                    continue

            # auto_confirm=true：遇到 154 确认卡时由 Worker 自动提交“允许”并继续下一轮（逐次登记，超限回落人工门禁）
            auto_confirm = bool(req_cfg.get("auto_confirm"))
            action_card = next((p for p in prompts if p.get("kind") == "action_card"), None)
            if auto_confirm and ok and action_card and not cancel_event.is_set():
                with _task_flock(tid):
                    cur = _read_task_unlocked(tid)
                    n_existing = len(cur.get("approvals_auto") or []) if cur else 0
                if max(n_existing, local_auto_approvals) < MAX_AUTO_APPROVALS_PER_TASK:
                    choice = _pick_auto_confirm_choice(action_card)
                    if choice:
                        with _task_flock(tid):
                            cur = _read_task_unlocked(tid)
                            if cur and cur.get("worker_token") == worker_token and cur.get("status") == "running":
                                appr = {
                                    "title": str(action_card.get("title") or ""),
                                    "choice": choice,
                                    "warning": _redact_diagnostic(str(action_card.get("warning") or ""))[:300],
                                    "at": _utc_now_iso(),
                                }
                                cur["approvals_auto"] = [*(cur.get("approvals_auto") or []), appr]
                                cur["updated_at"] = _utc_now_iso()
                                _write_task_unlocked(tid, cur)
                        _append_worker_log(tid, f"[auto_confirm] 已自动放行 154 确认卡: {action_card.get('title')!r} -> {choice!r}")
                        # 与 agx_task_reply 分支 1 同一条提交路径：把按钮文本作为下一轮提示词续跑同一会话
                        conv_id = str(summary.get("conversationId") or conv_id)
                        parent_req_id = str(summary.get("requestId") or parent_req_id)
                        parent_resp_id = str(summary.get("responseId") or parent_resp_id)
                        with _task_flock(tid):
                            cur = _read_task_unlocked(tid)
                            if cur and cur.get("worker_token") == worker_token:
                                cur["conversation_id"] = conv_id
                                cur["parent_request_id"] = parent_req_id
                                cur["parent_response_id"] = parent_resp_id
                                cur["updated_at"] = _utc_now_iso()
                                _write_task_unlocked(tid, cur)
                        prompt_text = choice
                        local_auto_approvals += 1
                        turn_index += 1
                        continue
                # 已达自动放行上限或卡片无可用按钮：保留卡片，按 needs_approval 回落人工门禁
                _append_worker_log(tid, f"[auto_confirm] 自动放行已达上限 {MAX_AUTO_APPROVALS_PER_TASK} 或卡片无可用按钮，回落人工审批")
            break

        final_status = _derive_terminal_status(ok, prompts, cancelled)

        err_list: list[str] = []
        quota_limited = any(_is_quota_error(e) for e in (summary.get("errors") or []))
        for e in summary.get("errors") or []:
            if isinstance(e, dict):
                cs = ga.format_error_code(e)
                msg = _redact_diagnostic(str(e.get("message") or e))
                hint = ga.error_hint_for_code(cs)
                err_list.append(f"code={cs} {msg}{hint}")
            else:
                err_list.append(_redact_diagnostic(str(e)))
        if result.get("timed_out"):
            err_list.append(f"流式请求达到 {int(req_cfg.get('timeout') or ga._get_effective_stream_timeout())}s 超时限制。")
        if not ok and not cancelled and not err_list:
            err_list.append(_redact_diagnostic(str(result.get("stderr_text") or result.get("raw_preview") or "未知错误")[:300]))

        raw_ans = str(summary.get("text") or "")
        disp_ans = str(summary.get("display_text") if summary.get("display_text") is not None else raw_ans)
        code_blocks = ga.extract_code_blocks(raw_ans)

        with _task_flock(tid):
            cur = _read_task_unlocked(tid)
            if not cur or cur.get("worker_token") != worker_token:
                return 0
            if summary.get("conversationId"):
                cur["conversation_id"] = str(summary["conversationId"])
            if summary.get("requestId"):
                cur["parent_request_id"] = str(summary["requestId"])
            if summary.get("responseId"):
                cur["parent_response_id"] = str(summary["responseId"])
            cur["status"] = final_status
            cur["worker_pid"] = 0
            cur["model_actual"] = str(summary.get("modelAttributionName") or (result.get("meta") or {}).get("model_display") or "")
            cur["elapsed"] = round(float(result.get("elapsed") or 0.0), 2)
            cur["telemetry"] = result.get("telemetry") or summary.get("telemetry") or {}
            cur["text"] = raw_ans
            cur["display_text"] = disp_ans
            cur["thoughts"] = list(summary.get("thoughts") or live_thoughts)
            cur["status_updates"] = list(summary.get("status_updates") or live_statuses)
            cur["code_blocks"] = code_blocks
            cur["interactive_prompts"] = prompts
            cur["errors"] = err_list
            cur["quota_limited"] = quota_limited
            cur["updated_at"] = _utc_now_iso()
            rounds = list(cur.get("rounds") or [])
            rounds.append({
                "round": len(rounds) + 1,
                "prompt_preview": prompt_text[:200],
                "status": final_status,
                "elapsed": cur["elapsed"],
                "request_id": cur.get("parent_request_id") or "",
                "response_id": cur.get("parent_response_id") or "",
                "completed_at": cur["updated_at"],
            })
            cur["rounds"] = rounds[-20:]
            if final_status == "completed" and req_cfg.get("pool_prime") and cur.get("conversation_id"):
                _pool_push(str(cur["conversation_id"]))
                _append_worker_log(tid, f"[pool] 预热会话已入池: {cur['conversation_id']}")
            if final_status in TERMINAL_LAND_STATUSES:
                _land_and_notify(cur)
            _write_task_unlocked(tid, cur)
        _sync_relay_from_completed_task(cur)
        return 0 if ok else 1
    except Exception as exc:  # noqa: BLE001
        err_detail = _redact_diagnostic(f"{type(exc).__name__}: {exc}")
        with _task_flock(tid):
            cur = _read_task_unlocked(tid)
            if cur and cur.get("worker_token") == worker_token:
                cur["status"] = "cancelled" if cancel_event.is_set() else "failed"
                cur["worker_pid"] = 0
                cur["errors"] = [err_detail]
                cur["updated_at"] = _utc_now_iso()
                # failed 与正常终态一样落盘并通知（cancelled 不在 TERMINAL_LAND_STATUSES 内，不通知）
                if cur["status"] in TERMINAL_LAND_STATUSES:
                    _land_and_notify(cur)
                _write_task_unlocked(tid, cur)
        traceback.print_exc(file=sys.stderr)
        return 1


def _make_sigterm_cancel_event() -> Any:
    import threading

    ev = threading.Event()

    def _handle(_signum: int, _frame: Any) -> None:
        ev.set()

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    return ev


def _watch_task_file(task_id: str, resources: ExitStack) -> select.kqueue | None:
    """在任务锁内订阅当前文件，避免读完到订阅之间错过 worker 的原子替换。"""
    if not hasattr(select, "kqueue"):
        return None
    try:
        task_file = resources.enter_context(_task_json_path(task_id).open("rb"))
        queue = select.kqueue()
        resources.callback(queue.close)
        change = select.kevent(
            task_file.fileno(), filter=select.KQ_FILTER_VNODE,
            flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
            fflags=select.KQ_NOTE_DELETE | select.KQ_NOTE_RENAME | select.KQ_NOTE_WRITE,
        )
        queue.control([change], 0, 0)
        return queue
    except OSError:
        return None  # 不支持文件事件的文件系统仍可使用轮询


def _wait_task_briefly(task_id: str, wait_seconds: float) -> dict[str, Any]:
    """事件只负责唤醒；以锁内重读的账本为准，最多每 400ms 复查一次存活。"""
    cap = max(0.0, min(float(wait_seconds or 0.0), MAX_WAIT_SECONDS))
    deadline = time.monotonic() + cap
    while True:
        # 每次 os.replace 都更换 inode，必须对新文件重新订阅。
        with ExitStack() as resources:
            with _task_flock(task_id):
                t = _read_task_unlocked(task_id)
                if t is None:
                    raise ValueError(f"未找到任务: {task_id}")
                t = _reconcile_task_unlocked(task_id, t)
                if t.get("status") != "running":
                    break
                if time.monotonic() >= deadline:
                    return t
                queue = _watch_task_file(task_id, resources)
            wake_by = min(deadline, time.monotonic() + 0.4)
            if queue is not None:
                try:
                    events = queue.control(None, 1, max(0.0, wake_by - time.monotonic()))
                    if not events or not (events[0].flags & select.KQ_EV_ERROR):
                        continue
                except OSError:
                    pass
        time.sleep(max(0.0, wake_by - time.monotonic()))
    _sync_relay_from_completed_task(t)
    return t


def _public_task_view(task: dict[str, Any], *, max_text_chars: int = 16000) -> dict[str, Any]:
    """生成给 MCP 调用方的干净结构化任务视图（无内部令牌、限制超长正文防爆上下文）。"""
    status = str(task.get("status") or "unknown")
    disp = str(task.get("display_text") or task.get("text") or "")
    truncated = False
    if max_text_chars > 0 and len(disp) > max_text_chars:
        disp = disp[:max_text_chars] + f"\n... (共 {len(disp)} 字符，已截断；可用 agx_conversation_read 或调大 max_text_chars 查看)"
        truncated = True
    view: dict[str, Any] = {
        "task_id": task.get("task_id"),
        "status": status,
        "conversation_id": task.get("conversation_id") or "",
        "parent_request_id": task.get("parent_request_id") or "",
        "parent_response_id": task.get("parent_response_id") or "",
        "model": task.get("model_actual") or (task.get("pending_request") or {}).get("model") or "",
        "elapsed": task.get("elapsed", 0.0),
        "telemetry": task.get("telemetry") or {},
        "round_count": len(task.get("rounds") or []),
        "updated_at": task.get("updated_at") or "",
    }
    if task.get("result_path"):
        view["result_path"] = str(task["result_path"])
    if task.get("approvals_auto"):
        view["approvals_auto"] = list(task["approvals_auto"])
    if task.get("quota_limited"):
        view["quota_limited"] = True
    if task.get("pool_conv_reused"):
        view["pool_conv_reused"] = True
    if status == "running":
        view["live_thoughts"] = list(task.get("live_thoughts") or [])[-6:]
        view["live_statuses"] = list(task.get("live_statuses") or [])[-6:]
        view["live_text_preview"] = str(task.get("live_text_preview") or "")[-600:]
        view["next_action"] = "任务仍在云端运行，请稍后再次调用 agx_task_status 轮询。"
    else:
        view["display_text"] = disp
        view["text_truncated"] = truncated
        view["thoughts"] = list(task.get("thoughts") or [])[-12:]
        view["status_updates"] = list(task.get("status_updates") or [])[-12:]
        view["code_blocks"] = list(task.get("code_blocks") or [])
        view["interactive_prompts"] = list(task.get("interactive_prompts") or [])
        view["errors"] = list(task.get("errors") or [])
        if status == "needs_approval":
            view["next_action"] = (
                "云端沙盒弹出了 154 操作确认卡片。请先向终端用户完整展示 interactive_prompts 中的警告与命令详情，"
                "获得用户明确指示后再调用 agx_task_reply(task_id=..., action_choice=..., user_confirmed=true)。"
            )
        elif status == "needs_input":
            view["next_action"] = (
                "服务端弹出了 151 选择题问卷。请调用 agx_task_reply(task_id=..., questionnaire_answers=[...]) 提交答案继续。"
            )
    return view


# ---------------------------------------------------------------------------
# MCP 工具实现
# ---------------------------------------------------------------------------

def _tool_auth_status(args: dict[str, Any]) -> dict[str, Any]:
    verify = bool(args.get("verify", False))
    state = ga.load_state()
    cookie_str = ga.load_cookie()
    sync_error = ""
    if cookie_str and (verify or not state.get("synced_at")):
        try:
            state = ga.perform_sync(allow_unauth=False, quiet=True)
        except Exception as exc:  # noqa: BLE001
            sync_error = _redact_diagnostic(str(exc))
    if not state.get("logged_in"):
        try:
            import chrome_cookie as _cc

            ok_ref, new_ck, new_st = _cc.try_auto_refresh_from_chrome(state)
            if ok_ref and new_ck:
                cookie_str, state = new_ck, new_st
                sync_error = ""
        except Exception:  # noqa: BLE001
            pass
    cookies = ga.cookie_to_dict(cookie_str)
    health = ga.check_cookie_health(cookies)
    import doctor as _doctor

    cookie_meta = _doctor.cookie_staleness_info()
    defaults = ga.get_effective_defaults(state)
    models = [
        {
            "display": ga.model_display_name_from_record(m),
            "aliases": ga.model_short_aliases(m),
            "mode_id": m.get("id", ""),
            "category": m.get("mode_category", ""),
        }
        for m in (state.get("available_models") or [])
        if isinstance(m, dict)
    ]
    return {
        "logged_in": bool(state.get("logged_in")),
        "synced_at": state.get("synced_at") or "",
        "account_masked": ga.mask_secret(str(state.get("email") or ""), False),
        "authuser": state.get("authuser", "0"),
        "cookie_keys": health.get("total_keys", 0),
        "cookie_core_ok": bool(health.get("core_ok")),
        "webchannel_signing_ok": bool(health.get("signing_ok")),
        "cookie_age_hours": cookie_meta.get("age_hours"),
        "cookie_stale": bool(cookie_meta.get("stale")),
        "cookie_stale_threshold_hours": cookie_meta.get("stale_threshold_hours"),
        "defaults": defaults,
        "available_models": models,
        "sync_error": sync_error,
        "remediation": "" if state.get("logged_in") else "请在终端运行 `agx login` 导入并同步最新浏览器 Cookie。",
    }


def _load_auth_or_auto_refresh(*, sync_if_missing: bool = False) -> tuple[dict[str, Any], str]:
    """加载会话态与 Cookie；若缓存已标记掉线但绑定了本机 Chrome，后台无感刷新一次。"""
    state = ga.load_state()
    cookie_str = ga.load_cookie()
    if sync_if_missing and cookie_str and not state.get("synced_at"):
        state = ga.perform_sync(allow_unauth=False, quiet=True)
    if not state.get("logged_in"):
        try:
            import chrome_cookie as _cc

            ok_ref, new_ck, new_st = _cc.try_auto_refresh_from_chrome(state)
            if ok_ref and new_ck:
                return new_st, new_ck
        except Exception:  # noqa: BLE001
            pass
    return state, cookie_str


def _tool_conversations_list(args: dict[str, Any]) -> dict[str, Any]:
    state, cookie_str = _load_auth_or_auto_refresh()
    if not state.get("logged_in"):
        raise RuntimeError("当前未登录或 Cookie 已过期，请先在终端运行 `agx login` 连接本机 Chrome。")
    limit = max(1, min(int(args.get("limit", 25) or 25), 50))
    include_all = bool(args.get("include_all", True))
    page_token = str(args.get("page_token") or "").strip() or None
    query = str(args.get("query") or "").strip().lower()

    res = isup.fetch_account_conversations(
        state,
        cookie_str,
        limit=limit,
        include_all=include_all,
        page_token=page_token,
    )
    if res.get("auth_expired") and not res.get("conversations"):
        raise RuntimeError("当前登录 Cookie 已过期失效，请在宿主机终端运行一次 `agx login` 连接本机 Chrome。")
    convs = list(res.get("conversations") or [])
    if query:
        convs = [c for c in convs if query in str(c.get("title") or "").lower() or query in str(c.get("id") or "").lower()]
    return {
        "http_status": res.get("http_status", ""),
        "count": len(convs),
        "conversations": convs,
        "next_page_token": res.get("next_page_token") or "",
        "refreshed_from_chrome": bool(res.get("refreshed_from_chrome")),
    }


def _tool_conversation_read(args: dict[str, Any]) -> dict[str, Any]:
    target = str(args.get("conversation") or "").strip()
    if not target:
        raise ValueError("缺少必填参数 `conversation`（支持 c_xxx、网页 URL 或 share.gemini.google 分享短链）。")
    state, cookie_str = _load_auth_or_auto_refresh()
    if not state.get("logged_in"):
        raise RuntimeError("当前未登录或 Cookie 已过期，请先在终端运行 `agx login` 连接本机 Chrome。")
    limit = max(1, min(int(args.get("limit", 8) or 8), 20))
    max_chars = max(200, min(int(args.get("max_chars_per_turn", 4000) or 4000), 30000))
    include_thoughts = bool(args.get("include_thoughts", False))

    resolved = isup.resolve_conversation_target(target, state, cookie_str, load_turns=True, history_limit=limit)
    out_turns: list[dict[str, Any]] = []
    for idx, t in enumerate(resolved.get("turns") or [], 1):
        u_txt = str(t.get("user_text") or "")
        a_txt = str(t.get("display_text") or "")
        item: dict[str, Any] = {
            "turn_index": idx,
            "request_id": t.get("requestId") or "",
            "response_id": t.get("responseId") or "",
            "user_text": u_txt[:max_chars],
            "assistant_text": a_txt[:max_chars],
            "assistant_truncated": len(a_txt) > max_chars,
            "code_blocks": ga.extract_code_blocks(str(t.get("assistant_text") or "")),
            "interactive_prompts": list(t.get("interactive_prompts") or []),
        }
        if include_thoughts:
            item["thoughts"] = list(t.get("thoughts") or [])
        out_turns.append(item)
    return {
        "conversation_id": resolved["conversation_id"],
        "title": resolved.get("title") or "",
        "source": resolved.get("source") or "",
        "parent_request_id": resolved.get("parent_request_id") or "",
        "parent_response_id": resolved.get("parent_response_id") or "",
        "turns_count": len(out_turns),
        "turns": out_turns,
    }


def _tool_task_start(args: dict[str, Any]) -> dict[str, Any]:
    _cleanup_expired_tasks()
    prompt = str(args.get("prompt") or "").strip()
    if not prompt:
        raise ValueError("缺少必填参数 `prompt`。")

    # 校验模型/effort/通道/子模式参数，早失败不建脏任务
    state, _ = _load_auth_or_auto_refresh()
    if not state.get("logged_in"):
        raise RuntimeError("当前未登录或 Cookie 已过期，请先在终端运行 `agx login` 连接本机 Chrome。")

    model_arg = str(args.get("model") or "").strip() or None
    effort_arg = str(args.get("effort") or "").strip() or None
    transport_arg = str(args.get("transport") or "").strip().lower() or None
    feature_arg = _validate_mcp_feature_arg(args.get("feature_mode"), state)
    if model_arg is not None:
        ga.resolve_model_spec(model_arg, "", state)
    if effort_arg is not None:
        ga.resolve_effort_spec(effort_arg)
    if transport_arg is not None and transport_arg not in ("http", "webchannel"):
        raise ValueError("`transport` 仅支持 'http' 或 'webchannel'。")

    def_to = ga._get_effective_stream_timeout()
    timeout_s = max(MIN_TIMEOUT_SECONDS, min(int(args.get("timeout", def_to) or def_to), MAX_TIMEOUT_SECONDS))
    wait_s = max(0.0, min(float(args.get("wait_seconds", 0.0) or 0.0), MAX_WAIT_SECONDS))
    conv_target = str(args.get("conversation") or "").strip()
    pool_conv_reused = False
    # 预热任务（pool_prime）本身不吃池：否则 agx_task_prepare 会把现有会话 pop 走，
    # 预热完成后又推回同一条 id（dedup），池大小原地踏步。
    if not conv_target and not bool(args.get("pool_prime", False)):
        conv_target = _pool_pop()
        pool_conv_reused = bool(conv_target)
    auto_confirm = bool(args.get("auto_confirm", False))
    inline_local_files = bool(args.get("inline_local_files", False))
    project_dir = str(args.get("project_dir") or "").strip()
    if inline_local_files:
        # 早失败：目录无效时不建脏任务
        _resolve_inline_project_dir(project_dir)

    task_id = f"gt_{int(time.time())}_{uuid.uuid4().hex[:8]}"
    worker_token = uuid.uuid4().hex
    now_iso = _utc_now_iso()

    task_doc: dict[str, Any] = {
        "task_id": task_id,
        "status": "running",
        "created_at": now_iso,
        "updated_at": now_iso,
        "round_started_ts": time.time(),
        "worker_pid": 0,
        "worker_token": worker_token,
        "conversation_id": conv_target if isup.CONV_ID_RE.match(conv_target) else "",
        "parent_request_id": str(args.get("parent_request_id") or "").strip(),
        "parent_response_id": str(args.get("parent_response_id") or "").strip(),
        "pending_request": {
            "prompt": prompt,
            "conversation_target": conv_target,
            "model": model_arg,
            "effort": effort_arg,
            "transport": transport_arg,
            "feature_mode": feature_arg,
            "timeout": timeout_s,
            "auto_confirm": auto_confirm,
            "inline_local_files": inline_local_files,
            "project_dir": project_dir,
            "pool_prime": bool(args.get("pool_prime", False)),
        },
        "pool_conv_reused": pool_conv_reused,
        "rounds": [],
        "live_thoughts": [],
        "live_statuses": [],
        "live_text_preview": "",
        "errors": [],
    }

    with _task_flock(task_id):
        _write_task_unlocked(task_id, task_doc)
        pid = _spawn_detached_worker(task_id, worker_token)
        task_doc["worker_pid"] = pid
        _write_task_unlocked(task_id, task_doc)

    if wait_s > 0:
        task_doc = _wait_task_briefly(task_id, wait_s)
    return _public_task_view(task_doc)


def _tool_task_prepare(args: dict[str, Any]) -> dict[str, Any]:
    """预热会话池：派发 N 条只回复 OK 的微型任务，完成后其会话 id 入池，供后续 agx_task_start 复用。"""
    _cleanup_expired_tasks()
    try:
        count = int(args.get("count", 2) or 2)
    except (TypeError, ValueError):
        raise ValueError("`count` 必须是 1-5 的整数。")
    if not 1 <= count <= MAX_POOL_PREPARE_COUNT:
        raise ValueError(f"`count` 必须在 1-{MAX_POOL_PREPARE_COUNT} 之间。")
    started: list[dict[str, Any]] = []
    for _ in range(count):
        view = _tool_task_start({"prompt": POOL_PRIME_PROMPT, "pool_prime": True, "wait_seconds": 0})
        started.append({"task_id": view.get("task_id", ""), "status": view.get("status", "")})
    return {"prepared": started, "pool_size_now": _pool_size(), "note": "预热任务完成后会话自动入池；agx_task_start 未指定 conversation 时按 FIFO 复用。"}


def _tool_task_status(args: dict[str, Any]) -> dict[str, Any]:
    raw_tid = str(args.get("task_id") or "").strip()
    if not raw_tid:
        # 列出近期所有本地 MCP 任务摘要
        items: list[dict[str, Any]] = []
        for p in sorted(_tasks_dir().glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True)[:20]:
            tid = p.stem
            if not TASK_ID_RE.fullmatch(tid):
                continue
            with _task_flock(tid):
                t = _read_task_unlocked(tid)
                if t is None:
                    continue
                t = _reconcile_task_unlocked(tid, t)
                items.append({
                    "task_id": tid,
                    "status": t.get("status"),
                    "conversation_id": t.get("conversation_id") or "",
                    "rounds": len(t.get("rounds") or []),
                    "updated_at": t.get("updated_at") or "",
                })
        return {"count": len(items), "tasks": items}

    tid = _validate_task_id(raw_tid)
    wait_s = max(0.0, min(float(args.get("wait_seconds", 0.0) or 0.0), MAX_WAIT_SECONDS))
    max_chars = max(500, min(int(args.get("max_text_chars", 16000) or 16000), 60000))
    task = _wait_task_briefly(tid, wait_s)
    return _public_task_view(task, max_text_chars=max_chars)


def _tool_task_reply(args: dict[str, Any]) -> dict[str, Any]:
    tid = _validate_task_id(str(args.get("task_id") or ""))
    wait_s = max(0.0, min(float(args.get("wait_seconds", 0.0) or 0.0), MAX_WAIT_SECONDS))

    with _task_flock(tid):
        task = _read_task_unlocked(tid)
        if task is None:
            raise ValueError(f"未找到任务: {tid}")
        task = _reconcile_task_unlocked(tid, task)
        cur_status = str(task.get("status") or "")
        if cur_status == "running":
            raise RuntimeError(f"任务 {tid} 仍在运行中，请等待完成或先调用 agx_task_cancel。")

        prompts = list(task.get("interactive_prompts") or [])
        reply_text = ""

        # 分支 1：154 操作确认卡片强制安全门禁
        if cur_status == "needs_approval":
            action_card = next((p for p in prompts if p.get("kind") == "action_card"), None)
            if not bool(args.get("user_confirmed", False)):
                raise PermissionError(
                    "安全门禁拦截：当前任务处于 `needs_approval`（154 操作确认卡片）。"
                    "必须先向终端用户展示风险提示与完整命令详情并取得明确确认，然后携带 `user_confirmed: true` 与 `action_choice` 提交。"
                )
            choice = str(args.get("action_choice") or args.get("prompt") or "").strip()
            if not choice:
                raise ValueError("请提供 `action_choice`（例如卡片中的 '允许' 或 '不允许'）。")
            if action_card:
                valid_vals = {
                    str(o.get("value") or "").strip()
                    for o in (action_card.get("options") or [])
                } | {
                    str(o.get("label") or "").strip()
                    for o in (action_card.get("options") or [])
                }
                if valid_vals and choice not in valid_vals:
                    raise ValueError(f"`action_choice` 必须是卡片提供的按钮之一: {sorted(valid_vals)}")
            reply_text = choice

        # 分支 2：151 多题选择问卷结构化作答
        elif args.get("questionnaire_answers") is not None:
            q_answers = args.get("questionnaire_answers")
            if not isinstance(q_answers, list) or not q_answers:
                raise ValueError("`questionnaire_answers` 必须是非空字符串数组。")
            q_card = next((p for p in prompts if p.get("kind") == "questionnaire"), None)
            if not q_card:
                raise ValueError("当前任务末轮没有待回答的 151 选择题问卷。")
            qs = q_card.get("questions") or []
            if len(q_answers) != len(qs):
                raise ValueError(f"题目数量不匹配：需要 {len(qs)} 个答案，实际收到 {len(q_answers)} 个。")
            st_loc, _ = _load_auth_or_auto_refresh()
            reply_text = isup.format_questionnaire_answer(
                qs,
                [str(x) for x in q_answers],
                locale=ga._get_effective_locale(st_loc),
            )

        # 分支 3：按编号选中 Elicitations 推荐方向
        elif args.get("elicitation_index") is not None:
            idx = int(args["elicitation_index"])
            el_card = next((p for p in prompts if p.get("kind") == "elicitations"), None)
            if not el_card:
                raise ValueError("当前任务末轮没有推荐追问选项。")
            opts = el_card.get("options") or []
            if not (1 <= idx <= len(opts)):
                raise ValueError(f"`elicitation_index` 超出范围（可选 1-{len(opts)}）。")
            reply_text = str(opts[idx - 1]["value"])

        # 分支 4：常规续聊追问
        else:
            reply_text = str(args.get("prompt") or "").strip()

        if not reply_text:
            raise ValueError("缺少回复内容：请提供 `prompt`、`questionnaire_answers`、`action_choice` 或 `elicitation_index`。")

        prev_req = dict(task.get("pending_request") or {})
        def_rep_to = ga._get_effective_stream_timeout()
        timeout_s = max(
            MIN_TIMEOUT_SECONDS,
            min(int(args.get("timeout") or prev_req.get("timeout") or def_rep_to), MAX_TIMEOUT_SECONDS),
        )
        worker_token = uuid.uuid4().hex
        task["status"] = "running"
        task["round_started_ts"] = time.time()
        task["worker_token"] = worker_token
        task["updated_at"] = _utc_now_iso()
        task["live_thoughts"] = []
        task["live_statuses"] = []
        task["live_text_preview"] = ""
        task["errors"] = []
        st_rep, _ = _load_auth_or_auto_refresh()
        rep_fm = _validate_mcp_feature_arg(args.get("feature_mode") or prev_req.get("feature_mode"), st_rep)
        task["pending_request"] = {
            "prompt": reply_text,
            "conversation_target": str(task.get("conversation_id") or ""),
            "model": str(args.get("model") or prev_req.get("model") or "").strip() or None,
            "effort": str(args.get("effort") or prev_req.get("effort") or "").strip() or None,
            "transport": str(args.get("transport") or prev_req.get("transport") or "").strip() or None,
            "feature_mode": rep_fm,
            "timeout": timeout_s,
            "auto_confirm": bool(args.get("auto_confirm", prev_req.get("auto_confirm", False))),
            "inline_local_files": bool(args.get("inline_local_files", prev_req.get("inline_local_files", False))),
            "project_dir": str(args.get("project_dir") or prev_req.get("project_dir") or "").strip(),
        }
        _write_task_unlocked(tid, task)
        pid = _spawn_detached_worker(tid, worker_token)
        task["worker_pid"] = pid
        _write_task_unlocked(tid, task)

    if wait_s > 0:
        task = _wait_task_briefly(tid, wait_s)
    return _public_task_view(task)


def _parse_mcp_model_and_effort(
    raw_model: str | None,
    raw_effort: str | None,
    state: dict[str, Any],
) -> tuple[str | None, str | None]:
    """解析 MCP 模型与思考强度（兼容 `carbon-max`、`gemini-4-neon-xhigh` 等组合写法）。"""
    m_val = str(raw_model or "").strip() or None
    e_val = str(raw_effort or "").strip().lower() or None
    if m_val is not None:
        try:
            import model_bridge as mb

            cleaned = mb.strip_provider_prefix(m_val)
            low = re.sub(r"[\s_]+", "-", cleaned.lower()).strip("-")
            low_no_gem = low.removeprefix("gemini-") if low.startswith("gemini-") else low
            for suffix, eff in mb.EFFORT_SUFFIX_RULES:
                if low_no_gem.endswith(suffix) and len(low_no_gem) > len(suffix):
                    cand_base = low_no_gem[: len(low_no_gem) - len(suffix)]
                    try:
                        ga.resolve_model_spec(cand_base, "", state)
                        m_val = cand_base
                        if e_val is None:
                            e_val = eff
                        break
                    except ValueError:
                        continue
            else:
                try:
                    ga.resolve_model_spec(m_val, "", state)
                except ValueError:
                    ga.resolve_model_spec(low_no_gem, "", state)
                    m_val = low_no_gem
        except ImportError:
            ga.resolve_model_spec(m_val, "", state)

    if e_val is not None:
        eff_aliases = {"xhigh": "max", "deep-think": "max", "deep": "max", "extended": "high", "standard": "low", "minimal": "low"}
        e_val = eff_aliases.get(e_val, e_val)
        ga.resolve_effort_spec(e_val)
    return m_val, e_val


def _build_mcp_selectable_catalog(state: dict[str, Any]) -> list[dict[str, Any]]:
    """根据当前登录账号 `available_models` 动态构造可选模型目录（离线未同步时回退通用预设）。"""
    avail = state.get("available_models")
    if isinstance(avail, list) and avail:
        catalog: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        eff_by_cat = {
            "MODE_CATEGORY_ULTRA": "max",
            "MODE_CATEGORY_PRO": "max",
            "MODE_CATEGORY_THINKING": "high",
            "MODE_CATEGORY_FAST_DYNAMIC_THINKING": "high",
            "MODE_CATEGORY_FAST": "auto",
            "MODE_CATEGORY_FLASH_PLUS": "auto",
            "MODE_CATEGORY_FLASH_LITE": "auto",
            "MODE_CATEGORY_AUTO": "auto",
        }
        cat_rank = {
            "MODE_CATEGORY_ULTRA": 0,
            "MODE_CATEGORY_PRO": 1,
            "MODE_CATEGORY_THINKING": 2,
            "MODE_CATEGORY_FAST_DYNAMIC_THINKING": 3,
            "MODE_CATEGORY_FLASH_PLUS": 4,
            "MODE_CATEGORY_FAST": 5,
            "MODE_CATEGORY_FLASH_LITE": 6,
            "MODE_CATEGORY_AUTO": 7,
        }
        sorted_avail = sorted(
            (r for r in avail if isinstance(r, dict)),
            key=lambda r: cat_rank.get(str(r.get("mode_category") or "").strip(), 6),
        )
        for rec in sorted_avail:
            disp = ga.model_display_name_from_record(rec)
            aliases = ga.model_short_aliases(rec)
            cat = str(rec.get("mode_category") or "")
            mid = str(rec.get("id") or "")
            primary_id = aliases[0] if aliases else (mid or disp.lower())
            if not primary_id or primary_id in seen_ids:
                continue
            seen_ids.add(primary_id)
            rec_eff = eff_by_cat.get(cat, "auto")
            sel_alias = f"{primary_id}-max" if cat == "MODE_CATEGORY_ULTRA" else (f"{primary_id}-xhigh" if cat == "MODE_CATEGORY_PRO" else primary_id)
            catalog.append({
                "id": primary_id,
                "selector_alias": sel_alias,
                "display": disp,
                "recommended_effort": rec_eff,
                "category": cat,
                "mode_id": mid,
            })
        if "auto" not in seen_ids:
            catalog.append({
                "id": "auto",
                "selector_alias": "auto",
                "display": "Auto (Gemini Web Dynamic)",
                "recommended_effort": "auto",
                "category": "MODE_CATEGORY_AUTO",
            })
        return catalog

    return [
        {"id": "auto", "selector_alias": "auto", "display": "Auto (Gemini Web Dynamic)", "recommended_effort": "auto", "category": "MODE_CATEGORY_AUTO"},
        {"id": "carbon", "selector_alias": "carbon-max", "display": "4 Carbon (Ultra / Deep Think)", "recommended_effort": "max", "category": "MODE_CATEGORY_ULTRA"},
        {"id": "neon", "selector_alias": "neon-xhigh", "display": "4 Neon (Pro / Extra High)", "recommended_effort": "max", "category": "MODE_CATEGORY_PRO"},
        {"id": "hydrogen", "selector_alias": "hydrogen", "display": "4 Hydrogen (Fast)", "recommended_effort": "auto", "category": "MODE_CATEGORY_FAST"},
    ]


def _validate_mcp_feature_arg(raw_val: Any, state: dict[str, Any]) -> str | None:
    s = str(raw_val or "").strip().lower()
    if not s:
        return None
    if s == "auto":
        return ga._normalize_feature_mode_key("auto", state)
    norm = ga._normalize_feature_mode_key(s, state)
    if norm not in ga.FEATURE_MODE_MAP:
        raise ValueError(f"`feature_mode` 仅支持: auto, {', '.join(ga.FEATURE_MODE_MAP.keys())}。")
    return norm


def _tool_mcp_model(args: dict[str, Any]) -> dict[str, Any]:
    """在 MCP 转发通道内部查看可选模型、热切换模型/思考强度、或开关/重置会话上下文转发绑定。"""
    state, cookie_str = _load_auth_or_auto_refresh()
    raw_sk = str(args.get("session_key") or "default").strip()
    m_val, e_val = _parse_mcp_model_and_effort(args.get("model"), args.get("effort"), state)
    f_val = _validate_mcp_feature_arg(args.get("feature_mode"), state)
    sub_id_arg = str(args.get("subagent_id") or "").strip() if args.get("subagent_id") is not None else None

    bind_conv = str(args.get("bind_conversation") or "").strip()
    resolved_bind: dict[str, Any] | None = None
    if bind_conv:
        if not state.get("logged_in"):
            raise RuntimeError("当前未登录 Gemini Agent，请先在终端运行 `agx login`。")
        resolved_bind = isup.resolve_conversation_target(bind_conv, state, cookie_str, load_turns=True, history_limit=2)

    if bool(args.get("update_global", False)) and (m_val or e_val or f_val):
        touched_keys: set[str] = set()
        with ga._state_flock():
            st_mut = ga.load_state() or state
            saved = dict(st_mut.get("defaults") or {}) if isinstance(st_mut.get("defaults"), dict) else {}
            if m_val:
                is_exact_hex = bool(re.fullmatch(r"[0-9a-fA-F]{16}", m_val))
                id_val = m_val if is_exact_hex else ""
                ga.resolve_model_spec(m_val, id_val, st_mut)
                saved["model"] = m_val
                saved["mode_id"] = id_val
                touched_keys.update(("model", "mode_id"))
            if e_val:
                ga.resolve_effort_spec(e_val)
                saved["effort"] = e_val
                touched_keys.add("effort")
            if f_val:
                saved["feature_mode"] = f_val
                touched_keys.add("feature_mode")
            st_mut["defaults"] = saved
            ga.save_state(st_mut)
            ga.save_env_file(st_mut)
            state = st_mut
        if touched_keys:
            try:
                import user_config as _uc

                _uc.clear_disk_defaults_keys(touched_keys)
            except Exception:  # noqa: BLE001
                pass

    defaults = ga.get_effective_defaults(state)
    with _relay_flock(raw_sk) as sk:
        rel = _read_relay_unlocked(sk)
        changed = False
        if args.get("relay_enabled") is not None:
            rel["relay_enabled"] = bool(args["relay_enabled"])
            changed = True
        if m_val is not None:
            rel["model"] = m_val
            changed = True
        if e_val is not None:
            rel["effort"] = e_val
            changed = True
        if f_val is not None:
            rel["feature_mode"] = f_val
            changed = True
        if sub_id_arg is not None and re.fullmatch(r"[A-Za-z0-9_-]{0,80}", sub_id_arg):
            rel["subagent_id"] = sub_id_arg
            changed = True
        if rel.get("relay_enabled"):
            if not rel.get("model"):
                rel["model"] = str(defaults.get("model") or "auto")
                changed = True
            if not rel.get("effort"):
                rel["effort"] = str(defaults.get("effort") or "auto")
                changed = True
        if bool(args.get("reset_context", False)):
            rel["conversation_id"] = ""
            rel["parent_request_id"] = ""
            rel["parent_response_id"] = ""
            rel["last_task_id"] = ""
            rel["last_synced_marker"] = ""
            rel["turn_count"] = 0
            rel["context_generation"] = uuid.uuid4().hex[:12]
            changed = True
        if resolved_bind is not None:
            rel["conversation_id"] = str(resolved_bind["conversation_id"])
            rel["parent_request_id"] = str(resolved_bind.get("parent_request_id") or "")
            rel["parent_response_id"] = str(resolved_bind.get("parent_response_id") or "")
            rel["last_task_id"] = ""
            rel["last_synced_marker"] = ""
            rel["turn_count"] = 0
            rel["context_generation"] = uuid.uuid4().hex[:12]
            changed = True
        if changed:
            try:
                cat_d, _, mid_d = ga.resolve_model_spec(str(rel.get("model") or defaults.get("model") or "auto"), "", state)
                rel["model_display"] = ga.format_model_display(cat_d, mid_d, state)
            except ValueError:
                rel["model_display"] = str(rel.get("model") or "auto")
            _write_relay_unlocked(sk, rel)

    eff_model = str(rel.get("model") or defaults.get("model") or "auto")
    eff_effort = str(rel.get("effort") or defaults.get("effort") or "auto")
    eff_feature = str(rel.get("feature_mode") or defaults.get("feature_mode") or "remy")
    try:
        cat_e, _, mid_e = ga.resolve_model_spec(eff_model, "", state)
        eff_display = ga.format_model_display(cat_e, mid_e, state)
    except ValueError:
        eff_display = eff_model

    return {
        "logged_in": bool(state.get("logged_in")),
        "session_key": rel["session_key"],
        "relay_enabled": bool(rel.get("relay_enabled")),
        "active_model": eff_model,
        "active_model_display": eff_display,
        "active_effort": eff_effort,
        "active_feature_mode": eff_feature,
        "conversation_id": rel.get("conversation_id") or "",
        "subagent_id": rel.get("subagent_id") or "",
        "turn_count": int(rel.get("turn_count") or 0),
        "last_task_id": rel.get("last_task_id") or "",
        "selectable_models": _build_mcp_selectable_catalog(state),
        "selectable_efforts": ["auto", "low", "medium", "high", "max"],
        "selectable_feature_modes": ["auto", *ga.FEATURE_MODE_MAP.keys()],
    }


def _tool_relay_chat(args: dict[str, Any]) -> dict[str, Any]:
    """主 Agent 透明上下文转发入口：按 session_key 自动延续同一条 Gemini Web 会话上下文并应用会话内所选 MCP 模型。"""
    _cleanup_expired_tasks()
    user_prompt = str(args.get("prompt") or "").strip()
    if not user_prompt:
        raise ValueError("缺少必填参数 `prompt`。")

    state, cookie_str = _load_auth_or_auto_refresh()
    if not state.get("logged_in"):
        raise RuntimeError("当前未登录或 Cookie 已过期，请先在终端运行 `agx login` 连接本机 Chrome。")

    raw_sk = str(args.get("session_key") or "default").strip()
    m_override, e_override = _parse_mcp_model_and_effort(args.get("model"), args.get("effort"), state)
    f_override = _validate_mcp_feature_arg(args.get("feature_mode"), state)
    sub_id_arg = str(args.get("subagent_id") or "").strip() if args.get("subagent_id") is not None else None

    bind_conv = str(args.get("bind_conversation") or "").strip()
    resolved_bind: dict[str, Any] | None = None
    if bind_conv:
        resolved_bind = isup.resolve_conversation_target(bind_conv, state, cookie_str, load_turns=True, history_limit=2)

    persist_model = bool(args.get("persist_model", True))
    enable_hook = args.get("relay_enabled")
    def_to = ga._get_effective_stream_timeout()
    timeout_s = max(MIN_TIMEOUT_SECONDS, min(int(args.get("timeout", def_to) or def_to), MAX_TIMEOUT_SECONDS))
    wait_s = max(0.0, min(float(args.get("wait_seconds", 25.0) if args.get("wait_seconds") is not None else 25.0), MAX_WAIT_SECONDS))

    with _relay_flock(raw_sk) as sk:
        rel = _read_relay_unlocked(sk)

        # 检查上一轮任务是否仍在运行或等待用户确认 154/151 卡片（除非显式 reset_context 或切换绑定会话）
        prev_tid = str(rel.get("last_task_id") or "").strip()
        bypass_prev = bool(args.get("reset_context", False)) or (resolved_bind is not None)
        if prev_tid and not bypass_prev and TASK_ID_RE.fullmatch(prev_tid):
            with _task_flock(prev_tid):
                prev_t = _read_task_unlocked(prev_tid)
                if prev_t is not None:
                    prev_t = _reconcile_task_unlocked(prev_tid, prev_t)
                    p_status = str(prev_t.get("status") or "")
                    if p_status == "running":
                        raise RuntimeError(
                            f"当前会话上一轮任务 ({prev_tid}) 仍在云端运行中；请调用 agx_task_status(task_id='{prev_tid}', wait_seconds=25) 等待结果，或调用 agx_task_cancel 终止后再发新消息。"
                        )
                    if p_status in ("needs_approval", "needs_input"):
                        _apply_task_to_relay_unlocked(rel, prev_t)
                        _write_relay_unlocked(sk, rel)
                        raise RuntimeError(
                            f"当前会话挂起在交互卡片状态 ({p_status}, task_id='{prev_tid}')；请先向用户展示卡片并调用 agx_task_reply(task_id='{prev_tid}', ...) 提交回复。"
                        )
                    # 原地幂等合并上一轮已完成任务的最新远端坐标，消除 Worker 释放 _task_flock 到获取 _relay_flock 间的跨进程竞态窗口
                    _apply_task_to_relay_unlocked(rel, prev_t)

        if bool(args.get("reset_context", False)):
            rel["conversation_id"] = ""
            rel["parent_request_id"] = ""
            rel["parent_response_id"] = ""
            rel["last_task_id"] = ""
            rel["last_synced_marker"] = ""
            rel["turn_count"] = 0
            rel["context_generation"] = uuid.uuid4().hex[:12]

        if resolved_bind is not None:
            rel["conversation_id"] = str(resolved_bind["conversation_id"])
            rel["parent_request_id"] = str(resolved_bind.get("parent_request_id") or "")
            rel["parent_response_id"] = str(resolved_bind.get("parent_response_id") or "")
            rel["last_task_id"] = ""
            rel["last_synced_marker"] = ""
            rel["turn_count"] = 0
            rel["context_generation"] = uuid.uuid4().hex[:12]

        if persist_model:
            if m_override is not None:
                rel["model"] = m_override
            if e_override is not None:
                rel["effort"] = e_override
            if f_override is not None:
                rel["feature_mode"] = f_override

        if enable_hook is not None:
            rel["relay_enabled"] = bool(enable_hook)
        if sub_id_arg and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", sub_id_arg):
            rel["subagent_id"] = sub_id_arg

        defaults = ga.get_effective_defaults(state)
        eff_model = m_override or str(rel.get("model") or defaults.get("model") or "auto")
        eff_effort = e_override or str(rel.get("effort") or defaults.get("effort") or "auto")
        eff_feature = f_override or str(rel.get("feature_mode") or defaults.get("feature_mode") or "remy")
        if not rel.get("model"):
            rel["model"] = eff_model
        if not rel.get("effort"):
            rel["effort"] = eff_effort
        try:
            cat_d, _, mid_d = ga.resolve_model_spec(eff_model, "", state)
            rel["model_display"] = ga.format_model_display(cat_d, mid_d, state)
        except ValueError:
            rel["model_display"] = eff_model

        conv_id = str(rel.get("conversation_id") or "")
        parent_req_id = str(rel.get("parent_request_id") or "")
        parent_resp_id = str(rel.get("parent_response_id") or "")
        ctx_gen = str(rel.get("context_generation") or "")
        if not ctx_gen:
            ctx_gen = uuid.uuid4().hex[:12]
            rel["context_generation"] = ctx_gen

        # 组装转发载荷：仅在远端尚未建立会话（首轮或重置后首轮）注入 prior_context，防止历史重复叠加
        prompt_sections: list[str] = []
        prior_ctx = str(args.get("prior_context") or "").strip()
        if prior_ctx and not conv_id:
            prompt_sections.append(f"[Prior Host Conversation Context]\n{prior_ctx}")
        local_ctx = str(args.get("local_context") or "").strip()
        if local_ctx:
            prompt_sections.append(f"[Host Workspace / Local Tool Context]\n{local_ctx}")
        prompt_sections.append(user_prompt)
        composed_prompt = "\n\n".join(prompt_sections)

        task_id = f"gt_{int(time.time())}_{uuid.uuid4().hex[:8]}"
        worker_token = uuid.uuid4().hex
        now_iso = _utc_now_iso()
        task_doc: dict[str, Any] = {
            "task_id": task_id,
            "status": "running",
            "created_at": now_iso,
            "updated_at": now_iso,
            "round_started_ts": time.time(),
            "worker_pid": 0,
            "worker_token": worker_token,
            "relay_session_key": sk,
            "relay_generation": ctx_gen,
            "conversation_id": conv_id,
            "parent_request_id": parent_req_id,
            "parent_response_id": parent_resp_id,
            "pending_request": {
                "prompt": composed_prompt,
                "conversation_target": conv_id,
                "model": eff_model,
                "effort": eff_effort,
                "transport": None,
                "feature_mode": eff_feature,
                "timeout": timeout_s,
            },
            "rounds": [],
            "live_thoughts": [],
            "live_statuses": [],
            "live_text_preview": "",
            "errors": [],
        }

        with _task_flock(task_id):
            _write_task_unlocked(task_id, task_doc)
            pid = _spawn_detached_worker(task_id, worker_token)
            task_doc["worker_pid"] = pid
            _write_task_unlocked(task_id, task_doc)

        rel["last_task_id"] = task_id
        _write_relay_unlocked(sk, rel)

    if wait_s > 0:
        task_doc = _wait_task_briefly(task_id, wait_s)

    view = _public_task_view(task_doc)
    view["session_key"] = sk
    view["selected_model"] = eff_model
    view["selected_effort"] = eff_effort
    view["selected_feature_mode"] = eff_feature
    return view


def _tool_task_cancel(args: dict[str, Any]) -> dict[str, Any]:
    tid = _validate_task_id(str(args.get("task_id") or ""))
    killed = False
    with _task_flock(tid):
        task = _read_task_unlocked(tid)
        if task is None:
            raise ValueError(f"未找到任务: {tid}")
        pid = int(task.get("worker_pid") or 0)
        if pid > 1 and _is_expected_worker_alive(pid, tid):
            try:
                pgid = os.getpgid(pid)
                if pgid == pid and pgid != os.getpgrp():
                    os.killpg(pgid, signal.SIGTERM)
                else:
                    os.kill(pid, signal.SIGTERM)
                killed = True
            except OSError:
                pass
        task["status"] = "cancelled"
        task["worker_pid"] = 0
        task["worker_token"] = uuid.uuid4().hex  # 使旧 Worker 后续写回失效
        task["updated_at"] = _utc_now_iso()
        _write_task_unlocked(tid, task)
    return {"task_id": tid, "status": "cancelled", "signal_sent": killed}


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "agx_auth_status",
        "description": "只读检查本机 agx（Gemini 网页版 Agent）登录状态、Cookie 健康度、默认配置与账号实时可用模型清单。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "verify": {"type": "boolean", "description": "是否联网重新同步并验证登录态（默认 false）", "default": False},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "agx_conversations_list",
        "description": "只读列出账号在 Gemini 网页版中的历史聊天列表（支持关键字过滤与分页游标）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 25, "description": "每页拉取条数"},
                "include_all": {"type": "boolean", "default": True, "description": "是否包含非 Agent 的全部普通网页会话"},
                "query": {"type": "string", "description": "可选：按标题或会话 ID 子串过滤"},
                "page_token": {"type": "string", "description": "可选：上一页返回的 next_page_token"},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "agx_conversation_read",
        "description": "只读读取指定 Gemini 网页历史对话内容、父坐标、代码块与交互卡片（支持 c_xxx、网页 URL 或 share.gemini.google 分享短链）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "conversation": {"type": "string", "description": "必填：会话 ID（c_xxx）、gemini.google.com 会话链接或 share.gemini.google 分享短链"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 8, "description": "拉取最近轮数"},
                "max_chars_per_turn": {"type": "integer", "minimum": 200, "maximum": 30000, "default": 4000, "description": "每轮正文最大返回字符数"},
                "include_thoughts": {"type": "boolean", "default": False, "description": "是否返回思考过程摘要"},
            },
            "required": ["conversation"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "agx_task_start",
        "description": "向 Gemini 网页版 Agent/云端容器异步派发任务或续聊，立即返回 task_id（兼容长程 Carbon Deep Think，不受短超时或 stdio 进程回收影响）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string", "description": "必填：任务描述或提问内容"},
                "conversation": {"type": "string", "description": "可选：续聊目标（c_xxx、网页 URL 或分享短链）"},
                "model": {"type": "string", "description": "可选：模型代号（carbon / neon / hydrogen / auto），默认沿用 agx 全局配置"},
                "effort": {"type": "string", "description": "可选：思考强度（auto / low / medium / high / max）"},
                "feature_mode": {"type": "string", "enum": ["auto", "remy", "janus", "vesper", "chat"], "description": "可选：Agent 子模式（auto 自动检测 / remy 标准沙盒 / janus 设备操控 / vesper / chat 普通网页对话）"},
                "transport": {"type": "string", "enum": ["http", "webchannel"], "description": "可选：传输通道"},
                "timeout": {"type": "integer", "minimum": 30, "maximum": 3600, "default": 600, "description": "后台任务流式空闲超时秒数（默认 600，持续收到思考或正文期间自动续期）"},
                "wait_seconds": {"type": "number", "minimum": 0, "maximum": 25, "default": 0, "description": "可选：启动后短暂等待秒数（0 表示立即异步返回，>0 可让短任务一次拿结果）"},
                "auto_confirm": {"type": "boolean", "default": False, "description": "可选：遇到 154 操作确认卡时由 Worker 自动提交“允许”并继续（每次登记到 approvals_auto；单任务最多 10 次，超限回落 needs_approval）"},
                "inline_local_files": {"type": "boolean", "default": False, "description": "可选：按 project_dir 解析并内联提示词中的 @path 本地文件（默认关闭）"},
                "project_dir": {"type": "string", "description": "可选：inline_local_files 解析 @path 的基准目录（须为已存在目录）"},
            },
            "required": ["prompt"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "agx_task_prepare",
        "description": "预热 N 条后台会话（每条只回复 OK），完成后入池；后续 agx_task_start 未指定 conversation 时按 FIFO 复用，省去冷启动。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "count": {"type": "integer", "minimum": 1, "maximum": MAX_POOL_PREPARE_COUNT, "default": 2, "description": "预热会话数量（默认 2）"},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "agx_task_status",
        "description": "只读查询异步任务进度与结果（状态：running / needs_input / needs_approval / completed / failed / cancelled）；不传 task_id 则列出近期本地任务。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "可选：任务 ID；省略时列出近期任务摘要"},
                "wait_seconds": {"type": "number", "minimum": 0, "maximum": 25, "default": 0, "description": "可选：长轮询等待秒数（最多 25s）"},
                "max_text_chars": {"type": "integer", "minimum": 500, "maximum": 60000, "default": 16000, "description": "返回正文最大字符数"},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "agx_task_reply",
        "description": "对已有任务续发下一轮消息、提交 151 选择题答案或经用户确认后响应 154 操作确认卡（154 确认卡强制要求 user_confirmed=true）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "必填：目标任务 ID"},
                "prompt": {"type": "string", "description": "常规续聊文本"},
                "questionnaire_answers": {"type": "array", "items": {"type": "string"}, "description": "回答 151 多题选择问卷的有序答案数组"},
                "action_choice": {"type": "string", "description": "响应 154 操作确认卡的按钮文本（如 '允许' 或 '不允许'）"},
                "user_confirmed": {"type": "boolean", "default": False, "description": "154 安全确认门禁：仅在已向终端用户展示完整风险并获明确同意后才可设为 true"},
                "elicitation_index": {"type": "integer", "minimum": 1, "description": "按 1-based 编号选中推荐追问选项"},
                "model": {"type": "string", "description": "可选：续聊时热切换模型代号（carbon / neon / hydrogen / auto）"},
                "effort": {"type": "string", "description": "可选：续聊时覆盖思考强度（auto / low / medium / high / max）"},
                "feature_mode": {"type": "string", "enum": ["auto", "remy", "janus", "vesper", "chat"], "description": "可选：覆盖 Agent 子模式"},
                "transport": {"type": "string", "enum": ["http", "webchannel"], "description": "可选：覆盖传输通道"},
                "timeout": {"type": "integer", "minimum": 30, "maximum": 3600, "description": "可选：覆盖本轮流式空闲超时秒数"},
                "wait_seconds": {"type": "number", "minimum": 0, "maximum": 25, "default": 0, "description": "可选：短暂等待秒数"},
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "agx_task_cancel",
        "description": "终止正在运行的后台任务 Worker，保留已完成的会话上下文坐标。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "必填：要终止的任务 ID"},
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "agx_mcp_model",
        "description": "在 Gemini MCP 转发通道内部列出可选模型（4 Carbon / 4 Neon / 4 Hydrogen / Auto）、热切换当前会话或全局的 MCP 模型与思考强度（auto..max）、开启/关闭持久转发态或重置远端会话上下文。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_key": {"type": "string", "default": "default", "description": "宿主会话标识（建议传当前宿主 conversationId，以实现按会话独立绑定上下文与模型）"},
                "model": {"type": "string", "description": "可选：要切换的 MCP 模型（carbon / neon / hydrogen / auto / carbon-max / neon-xhigh 或 16 位 modeId）；省略时仅查询"},
                "effort": {"type": "string", "description": "可选：要切换的思考强度（auto / low / medium / high / max）"},
                "feature_mode": {"type": "string", "enum": ["auto", "remy", "janus", "vesper", "chat"], "description": "可选：Agent 子模式"},
                "relay_enabled": {"type": "boolean", "description": "可选：开启(true)或关闭(false)当前宿主会话的 Subagent 自动转发钩子"},
                "subagent_id": {"type": "string", "description": "可选：绑定负责本会话转发的常驻轻量 Subagent conversationId 以便后续轮次零开销复用"},
                "reset_context": {"type": "boolean", "default": False, "description": "可选：清空已绑定的远端 conversation_id 以开启新上下文（保留当前所选模型）"},
                "bind_conversation": {"type": "string", "description": "可选：将当前转发会话绑定到指定 Gemini 网页会话（c_xxx、URL 或分享短链）"},
                "update_global": {"type": "boolean", "default": False, "description": "可选：是否同时写入全局默认模型配置"},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "agx_relay_chat",
        "description": "主 Agent 透明上下文转发专用入口：自动按 session_key 持久化绑定并接续同一条 Gemini Web 远端会话上下文，使用 agx_mcp_model 选定的模型与思考强度执行对话（默认等待最多 25 秒返回结果；超长思考任务返回 running 与 task_id 供 agx_task_status 续查）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string", "description": "必填：本轮用户输入或主 Agent 执行本地工具后的回传信息"},
                "session_key": {"type": "string", "default": "default", "description": "宿主会话标识（传宿主 conversationId 即可自动维持多轮连续上下文）"},
                "prior_context": {"type": "string", "description": "可选：从普通会话中途切入 MCP 转发模式时，首轮附带的此前历史对话摘要（已建连后自动忽略防重复）"},
                "local_context": {"type": "string", "description": "可选：主 Agent 在本地工作区读取的相关代码片段、diff 或命令输出"},
                "model": {"type": "string", "description": "可选：切换或覆盖本会话的 MCP 模型（carbon / neon / hydrogen / auto）"},
                "effort": {"type": "string", "description": "可选：切换或覆盖思考强度（auto / low / medium / high / max）"},
                "feature_mode": {"type": "string", "enum": ["auto", "remy", "janus", "vesper", "chat"], "description": "可选：Agent 子模式"},
                "persist_model": {"type": "boolean", "default": True, "description": "若传了 model/effort，是否持久保存为该 session_key 后续轮次的默认 MCP 模型"},
                "relay_enabled": {"type": "boolean", "description": "可选：同步更新该会话的持久转发开关状态"},
                "subagent_id": {"type": "string", "description": "可选：记录执行本次转发的 Subagent conversationId，供宿主下一轮通过 send_message 复用"},
                "bind_conversation": {"type": "string", "description": "可选：绑定接续指定网页会话（c_xxx、URL 或分享短链）"},
                "reset_context": {"type": "boolean", "default": False, "description": "可选：重置远端上下文并开启全新会话"},
                "timeout": {"type": "integer", "minimum": 30, "maximum": 3600, "default": 600, "description": "后台流式空闲超时秒数"},
                "wait_seconds": {"type": "number", "minimum": 0, "maximum": 25, "default": 25, "description": "同步等待秒数（默认 25s，短中任务单次调用直出回复）"},
            },
            "required": ["prompt"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
    },
]

READONLY_TOOL_NAMES: frozenset[str] = frozenset({
    "agx_auth_status",
    "agx_conversations_list",
    "agx_conversation_read",
    "agx_task_status",
})

_TOOL_HANDLERS = {
    "agx_auth_status": _tool_auth_status,
    "agx_conversations_list": _tool_conversations_list,
    "agx_conversation_read": _tool_conversation_read,
    "agx_task_start": _tool_task_start,
    "agx_task_prepare": _tool_task_prepare,
    "agx_task_status": _tool_task_status,
    "agx_task_reply": _tool_task_reply,
    "agx_task_cancel": _tool_task_cancel,
    "agx_mcp_model": _tool_mcp_model,
    "agx_relay_chat": _tool_relay_chat,
}


def _emit_jsonrpc(payload: dict[str, Any]) -> None:
    wire = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
    sys.stdout.write(wire)
    sys.stdout.flush()


def _handle_jsonrpc_message(msg: dict[str, Any], *, readonly: bool = False) -> dict[str, Any] | None:
    msg_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    # 通知消息无 id，不返回响应
    if msg_id is None:
        return None

    if method == "initialize":
        client_ver = str(params.get("protocolVersion") or "").strip()
        chosen_ver = client_ver if client_ver in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0]
        mode_note = "（当前会话受限于 readonly 只读安全策略）" if readonly else ""
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": chosen_ver,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": (
                    f"通过 agx MCP 调用本机已登录的 Gemini 网页版 Agent/云端容器{mode_note}。"
                    "长任务请用 agx_task_start + agx_task_status 异步轮询；"
                    "若状态返回 needs_approval（154 操作确认卡），必须先向用户展示风险与命令原文并取得同意后再调 agx_task_reply(user_confirmed=true)。"
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        visible_tools = (
            [t for t in TOOL_DEFINITIONS if t["name"] in READONLY_TOOL_NAMES]
            if readonly
            else TOOL_DEFINITIONS
        )
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": visible_tools}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments")
        if tool_args is None:
            tool_args = {}
        if not isinstance(tool_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": "参数错误: arguments 必须是 JSON 对象。"}],
                },
            }
        if readonly and tool_name not in READONLY_TOOL_NAMES:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "isError": True,
                    "content": [{
                        "type": "text",
                        "text": f"安全策略拦截: 当前令牌或远程网关处于只读模式 (readonly)，禁止调用写操作工具 `{tool_name}`。",
                    }],
                },
            }
        handler = _TOOL_HANDLERS.get(tool_name)
        if handler is None:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"未知工具: {tool_name}"},
            }
        try:
            result_obj = handler(tool_args)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "isError": False,
                    "content": [{"type": "text", "text": json.dumps(result_obj, ensure_ascii=False, indent=2)}],
                    "structuredContent": result_obj,
                },
            }
        except Exception as exc:  # noqa: BLE001
            err_msg = _redact_diagnostic(f"{type(exc).__name__}: {exc}")
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": err_msg}],
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    """运行标准 stdio JSON-RPC 2.0 MCP Server（严格保持 stdout 纯净）。"""
    for raw_line in sys.stdin:
        line = raw_line.lstrip("\ufeff").strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            _emit_jsonrpc({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            })
            continue
        if isinstance(msg, list):
            for item in msg:
                if isinstance(item, dict):
                    resp = _handle_jsonrpc_message(item)
                    if resp is not None:
                        _emit_jsonrpc(resp)
        elif isinstance(msg, dict):
            resp = _handle_jsonrpc_message(msg)
            if resp is not None:
                _emit_jsonrpc(resp)
    return 0

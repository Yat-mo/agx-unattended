#!/usr/bin/env python3
"""离线测 MCP 本地任务路径：/opt/homebrew/bin/python3.12 -B scripts/bench_mcp.py"""

import os
import socket
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from unittest.mock import patch

from bench_baseline import BASE, ROOT, baseline

WARMUP, REPEATS = 2, 9


def compare(label, call, check, ablation):
    # 交替先后顺序，切换对照、校验和还原现场均不计时。
    samples = [[], []]
    for i in range(WARMUP + REPEATS):
        for mode in (i % 2, 1 - i % 2):
            with ExitStack() as stack:
                if mode:
                    stack.enter_context(ablation)
                start = time.perf_counter_ns()
                result = call()
                elapsed = time.perf_counter_ns() - start
            check(result)
            if i >= WARMUP:
                samples[mode].append(elapsed / 1e6)
    base, control = map(median, samples)
    print(f"{label:20} {base:9.3f} ms  {control:9.3f} ms  {base / control:7.2f}x")


def bench_start(ms):
    tasks = ms._tasks_dir()

    def check(view):
        tid = view["task_id"]
        doc = ms._read_task_unlocked(tid)
        assert view["status"] == doc["status"] == "running" and doc["task_id"] == tid
        assert doc["worker_pid"] == os.getpid() and doc["pending_request"]["prompt"] == "bench"
        ms._task_json_path(tid).unlink()
        ms._task_lock_path(tid).unlink()

    # 新鲜账本只走 glob + stat；对照保留转发会话清理、空池、锁和两次 fsync 写入。
    previous = 0
    for count in (0, 100, 1000, 5000):
        for i in range(previous, count):
            tid = f"gt_history_{i}"
            (tasks / f"{tid}.json").write_text(f'{{"task_id":"{tid}","status":"completed"}}')
        previous = count
        compare(f"start JSON={count}", lambda: ms._tool_task_start({"prompt": "bench", "wait_seconds": 0}),
                check, patch.object(ms, "_cleanup_expired_tasks", ms._cleanup_expired_relays))
        assert len(list(tasks.glob("*.json"))) == count
    for path in tasks.glob("gt_history_*.json"):
        path.unlink()


def bench_status(ms):
    ids = [f"gt_dummy_{i:02}" for i in range(20)]
    with ExitStack() as stack:
        for tid in ids:
            # 每个任务一个只等 stdin 关闭的进程；参数供真实 ps 核对，避开 2 秒宽限期。
            proc = stack.enter_context(subprocess.Popen(
                [sys.executable, "-B", "-I", "-S", "-c", "import sys; sys.stdin.read()", "_mcp-worker", tid],
                stdin=subprocess.PIPE))
            ms._write_task_unlocked(tid, {"task_id": tid, "status": "running", "worker_pid": proc.pid,
                                          "round_started_ts": time.time() - 10})

        def check(view):
            items = view["tasks"] if "tasks" in view else [view]
            assert len(items) == len(expected) and {t["task_id"] for t in items} == set(expected)
            assert all(t["status"] == "running" for t in items)

        for args, expected in (({"task_id": ids[0]}, ids[:1]), ({}, ids)):
            compare(f"status running={len(expected)}", lambda: ms._tool_task_status(args), check,
                    patch.object(ms, "_is_expected_worker_alive", lambda pid, tid: True))


def complete():
    """常驻子进程：stdin 只触发工作，stdout 时间戳不参与唤醒。"""
    home = Path(os.environ['AGX_HOME']).resolve()
    if home.parent != ROOT or not home.name.startswith('.bench-mcp-'):
        raise RuntimeError('必须使用隔离目录')
    sys.path.insert(0, str(ROOT / 'src'))
    import mcp_server as ms

    tid = sys.argv[-1]
    print('ready', flush=True)
    for delay in sys.stdin:
        time.sleep(int(delay) / 1000)
        with ms._task_flock(tid):
            running = ms._read_task_unlocked(tid)
            assert running['status'] == 'running' and running['worker_pid'] == os.getpid()
            ms._write_task_unlocked(tid, dict(running, status='completed', worker_pid=0))
            ready = time.monotonic_ns()
        print(ready, flush=True)


def bench_wait(ms):
    old = baseline('mcp_server')
    modes = ([old] if old else []) + [ms]
    tid = 'gt_bench_wait'
    print('wait_seconds=2；跨进程原子替换；' + (BASE[:7] + ' / ' if old else '') +
          '工作树；各预热 1 次，取 5 次中位数（毫秒）', flush=True)
    with subprocess.Popen([sys.executable, '-B', '-c', 'import bench_mcp; bench_mcp.complete()',
                           '_mcp-worker', tid], cwd=ROOT / 'scripts', stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as worker:
        if worker.stdout.readline().strip() != 'ready' or not ms._is_expected_worker_alive(worker.pid, tid):
            raise RuntimeError('无法验证基准 worker')
        running = dict(task_id=tid, status='running', worker_pid=worker.pid, round_started_ts=time.time() - 10)
        for delay in (50, 150, 250, 350):
            lag = [[] for _ in modes]
            total = [[] for _ in modes]
            for i in range(6):
                for j in range(len(modes)):
                    k = (i + j) % len(modes)
                    with ms._task_flock(tid):
                        ms._write_task_unlocked(tid, running)
                    start = time.monotonic_ns()
                    print(delay, file=worker.stdin, flush=True)
                    view = modes[k]._wait_task_briefly(tid, 2)
                    end = time.monotonic_ns()
                    ready = int(worker.stdout.readline())
                    assert view['task_id'] == tid and view['status'] == 'completed' and start <= ready <= end
                    if i:
                        lag[k].append((end - ready) / 1e6)
                        total[k].append((end - start) / 1e6)
            print(f'模拟工作 {delay:3}  落盘至返回', ' / '.join(f'{median(v):7.2f}' for v in lag),
                  ' 含模拟工作的总等待', ' / '.join(f'{median(v):7.2f}' for v in total), flush=True)
    assert worker.returncode == 0


def main():
    # 必须先隔离再导入：agx_cli 在导入时确定 BASE_DIR。
    with TemporaryDirectory(dir=ROOT, prefix=".bench-mcp-") as home, ExitStack() as stack:
        env = {"HOME": home, "AGX_HOME": home, "AGX_NOTIFY": "0", "PATH": "/bin:/usr/bin"}
        stack.enter_context(patch.dict(os.environ, env, clear=True))
        stack.enter_context(patch.object(socket, "socket", side_effect=RuntimeError("禁止联网")))
        sys.path.insert(0, str(ROOT / "src"))
        import mcp_server as ms

        if ms.ga.BASE_DIR != Path(home):
            raise RuntimeError("AGX_HOME 未隔离")
        stack.enter_context(patch.object(ms, "_load_auth_or_auto_refresh", lambda: ({"logged_in": True}, "")))
        stack.enter_context(patch.object(ms, "_spawn_detached_worker", lambda tid, token: os.getpid()))
        print(f"本地方法：预热 {WARMUP} 次，取 {REPEATS} 次中位数；不含鉴权、真实派发、网络和 MCP 传输")
        print("原路径 / 对照（start 跳过任务扫描，status 固定存活）仅为加速上限，不建议取消检查")
        bench_start(ms)
        bench_status(ms)
        bench_wait(ms)


if __name__ == "__main__":
    main()

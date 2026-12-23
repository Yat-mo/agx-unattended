"""离线验证任务的跨进程唤醒、轮询降级和超时。"""

import os
import select
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

SRC = Path(__file__).resolve().parents[1] / 'src'
sys.path.insert(0, str(SRC))
with tempfile.TemporaryDirectory() as home, patch.dict(os.environ, {'AGX_HOME': home, 'AGX_NOTIFY': '0'}):
    import mcp_server as ms


class TaskWaitTests(unittest.TestCase):
    tid = 'gt_wait_test'

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        base = patch.object(ms.ga, 'BASE_DIR', self.root)
        base.start()
        self.addCleanup(base.stop)
        self.write('running')

    def write(self, status):
        with ms._task_flock(self.tid):
            ms._write_task_unlocked(self.tid, dict(task_id=self.tid, status=status, round_started_ts=time.time()))

    def test_immediate_results_do_not_subscribe(self):
        with patch.object(ms, '_watch_task_file') as subscribe, patch.object(ms, '_sync_relay_from_completed_task') as sync:
            self.assertEqual(ms._wait_task_briefly(self.tid, 0)['status'], 'running')
            sync.assert_not_called()
            self.write('needs_approval')
            result = ms._wait_task_briefly(self.tid, 10)
            self.assertEqual(result['status'], 'needs_approval')
            sync.assert_called_once_with(result)
            with self.assertRaises(ValueError):
                ms._wait_task_briefly('gt_unknown', 1)
            subscribe.assert_not_called()

    def test_fallback_checks_again_at_deadline_without_minimum_oversleep(self):
        clock = Mock(time=time.time)
        now = 0.0

        def sleep(seconds):
            nonlocal now
            self.assertTrue(0 < seconds <= 0.4)
            now += seconds

        clock.monotonic = lambda: now
        clock.sleep.side_effect = sleep
        with patch.object(ms, 'time', clock), patch.object(ms, '_watch_task_file', return_value=None):
            result = ms._wait_task_briefly(self.tid, 0.41)
        self.assertEqual(result['status'], 'running')
        self.assertEqual(clock.sleep.call_count, 2)
        self.assertAlmostEqual(now, 0.41)

    def test_orphan_reconciled_before_wait(self):
        with ms._task_flock(self.tid):
            ms._write_task_unlocked(self.tid, dict(task_id=self.tid, status='running', worker_pid=0))
        with patch.object(ms, '_land_and_notify'), patch.object(ms, '_watch_task_file') as watch:
            self.assertEqual(ms._wait_task_briefly(self.tid, 1)['status'], 'failed')
            watch.assert_not_called()

    @unittest.skipUnless(hasattr(select, 'kqueue'), '需要 kqueue')
    def test_registration_and_wait_errors_close_handles_and_poll(self):
        for errors in ([OSError('register')], [None, OSError('wait')]):
            self.write('running')
            queue = Mock()
            queue.control.side_effect = errors
            with patch.object(select, 'kqueue', return_value=queue), \
                    patch.object(ms.time, 'sleep', side_effect=lambda _: self.write('cancelled')) as sleep:
                self.assertEqual(ms._wait_task_briefly(self.tid, 2)['status'], 'cancelled')
            queue.close.assert_called_once()
            sleep.assert_called_once()

    @unittest.skipUnless(hasattr(select, 'kqueue'), '需要 kqueue')
    def test_replace_wakes_both_waiters_and_rearms_after_progress(self):
        # 不靠耗时阈值判断：检查两个等待者每轮确实收到内核事件，而非轮询命中。
        ready = [threading.Event(), threading.Event()]
        armed, notified = [], []
        subscribe = ms._watch_task_file

        def watch(tid, resources):
            queue = subscribe(tid, resources)
            self.assertIsNotNone(queue)
            armed.append(queue)  # 调用时持有任务锁
            if len(armed) in (2, 4):
                ready[len(armed) // 2 - 1].set()

            def control(*args):
                events = queue.control(*args)
                if events:
                    notified.append(threading.get_ident())
                return events

            return Mock(control=control)

        writer = (
            'import mcp_server as ms, sys, time\n'
            'tid, status = sys.argv[1:]\n'
            'with ms._task_flock(tid):\n'
            '    ms._write_task_unlocked(tid, dict(task_id=tid, status=status, round_started_ts=time.time()))'
        )
        env = dict(HOME=str(self.root), AGX_HOME=str(self.root), AGX_NOTIFY='0')
        with patch.object(ms, '_watch_task_file', watch), ThreadPoolExecutor(2) as pool:
            waits = [pool.submit(ms._wait_task_briefly, self.tid, 2) for _ in range(2)]
            for event, status in zip(ready, ['running', 'completed']):
                self.assertTrue(event.wait(2))
                subprocess.run([sys.executable, '-B', '-c', writer, self.tid, status],
                               cwd=SRC, env=env, check=True, timeout=3)
            for wait in waits:
                self.assertEqual(wait.result(timeout=3)['status'], 'completed')
        self.assertEqual(len(set(notified)), 2)
        self.assertGreaterEqual(len(notified), 4)
        self.assertTrue(all(q.closed for q in armed))


if __name__ == '__main__':
    unittest.main()

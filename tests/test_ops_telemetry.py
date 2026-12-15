from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

if not os.environ.get("AGX_HOME"):
    import atexit, shutil

    _tmp_home = tempfile.mkdtemp(prefix="agx-ops-test-")
    os.environ["AGX_HOME"] = _tmp_home
    atexit.register(shutil.rmtree, _tmp_home, ignore_errors=True)
os.environ.setdefault("AGX_NOTIFY", "0")

import ops_telemetry as ops


class OpsTelemetryTests(unittest.TestCase):
    def test_record_and_compute_stats_respects_days_window(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            now = 1_800_000_000.0
            # 10 days old (outside 7d window)
            ops.record_task_event(
                {"task_id": "gt_old", "status": "completed", "pending_request": {"model": "m1"}, "round_started_ts": now - 10 * 86400 - 15},
                base_dir=root,
                now_ts=now - 10 * 86400,
            )
            # 1 day old completed
            ops.record_task_event(
                {
                    "task_id": "gt_ok",
                    "status": "completed",
                    "pending_request": {"model": "m1"},
                    "round_started_ts": now - 86400 - 20,
                    "pool_conv_reused": True,
                    "approvals_auto": [{"title": "a"}, {"title": "b"}],
                },
                base_dir=root,
                now_ts=now - 86400,
            )
            # 1 hour old quota-limited failure
            ops.record_task_event(
                {
                    "task_id": "gt_q",
                    "status": "failed",
                    "quota_limited": True,
                    "pending_request": {"model": "m2"},
                    "round_started_ts": now - 3600 - 10,
                },
                base_dir=root,
                now_ts=now - 3600,
            )

            s7 = ops.compute_stats(days=7, base_dir=root, now_ts=now)
            self.assertEqual(s7["total"], 2)
            self.assertEqual(s7["completed"], 1)
            self.assertEqual(s7["failed"], 1)
            self.assertEqual(s7["quota_limited"], 1)
            self.assertEqual(s7["pool_reused"], 1)
            self.assertEqual(s7["auto_approvals_total"], 2)
            self.assertAlmostEqual(s7["success_rate_pct"], 50.0)
            self.assertAlmostEqual(s7["avg_duration_sec"], 15.0)

            s_all = ops.compute_stats(days=0, base_dir=root, now_ts=now)
            self.assertEqual(s_all["total"], 3)
            self.assertEqual(s_all["completed"], 2)

    def test_prune_results_dry_run_and_delete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rdir = root / "results"
            rdir.mkdir()
            now = 1_800_000_000.0
            old_f = rdir / "gt_old.md"
            new_f = rdir / "gt_new.md"
            keep_other = rdir / "README.txt"
            old_f.write_text("old report", encoding="utf-8")
            new_f.write_text("fresh report", encoding="utf-8")
            keep_other.write_text("not md", encoding="utf-8")
            os.utime(old_f, (now - 100 * 86400, now - 100 * 86400))
            os.utime(new_f, (now - 5 * 86400, now - 5 * 86400))
            os.utime(keep_other, (now - 200 * 86400, now - 200 * 86400))

            dry = ops.prune_results(days=90, dry_run=True, base_dir=root, now_ts=now)
            self.assertEqual(dry["pruned_count"], 1)
            self.assertEqual(dry["pruned_files"], ["gt_old.md"])
            self.assertTrue(old_f.exists())

            real = ops.prune_results(days=90, dry_run=False, base_dir=root, now_ts=now)
            self.assertEqual(real["pruned_count"], 1)
            self.assertFalse(old_f.exists())
            self.assertTrue(new_f.exists())
            self.assertTrue(keep_other.exists())


    def test_quota_authuser_failover_and_retry_cli(self) -> None:
        import json
        from unittest import mock

        import agx_cli as ga
        import mcp_server as ms

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tasks_dir = root / "mcp_tasks"
            tasks_dir.mkdir(parents=True)
            results_dir = root / "results"
            results_dir.mkdir(parents=True)

            # 1) Test worker automatic authuser failover when AGX_FALLBACK_AUTHUSERS is set
            task_id = "gt_failover_1"
            task_path = tasks_dir / f"{task_id}.json"
            task_path.write_text(
                json.dumps({
                    "task_id": task_id,
                    "status": "running",
                    "worker_token": "tok_f",
                    "worker_pid": os.getpid(),
                    "conversation_id": "c_old_acct8",
                    "pending_request": {"prompt": "heavy work", "timeout": 60},
                }),
                encoding="utf-8",
            )
            (tasks_dir / f"{task_id}.log").write_text("", encoding="utf-8")

            seen_authusers: list[str] = []
            seen_convs: list[str] = []
            turns = iter([
                {"ok": False, "summary": {"errors": [{"status": "RESOURCE_EXHAUSTED", "message": "quota"}]}},
                {"ok": True, "summary": {"text": "done on slot 0", "conversationId": "c_new_acct0"}},
            ])

            def fake_stream(prompt, state, cookie_str, **kwargs):
                seen_authusers.append(str(state.get("authuser")))
                seen_convs.append(str(kwargs.get("conversation_id") or ""))
                return next(turns)

            with mock.patch.object(ga, "BASE_DIR", root), \
                 mock.patch.dict(os.environ, {"AGX_FALLBACK_AUTHUSERS": "0,1", "AGX_NOTIFY": "0"}), \
                 mock.patch.object(ms, "_load_auth_or_auto_refresh", return_value=({"logged_in": True, "authuser": "8"}, "ck")), \
                 mock.patch.object(ga, "perform_sync", return_value={"logged_in": True, "authuser": "0", "rpc_prefix": "/_/BardChatUi/data"}) as sync_mock, \
                 mock.patch.object(ms.ga, "stream_gemini_turn", side_effect=fake_stream):
                rc = ms.run_detached_worker(task_id, "tok_f")

            self.assertEqual(rc, 0)
            sync_mock.assert_called_once()
            self.assertEqual(seen_authusers, ["8", "0"])
            self.assertEqual(seen_convs, ["c_old_acct8", ""])
            final_t = json.loads(task_path.read_text(encoding="utf-8"))
            self.assertEqual(final_t["status"], "completed")
            self.assertEqual(final_t["switched_authusers"], ["0"])

            # 2) Test retry_quota_tasks (dry-run + real + idempotent second run)
            q_id = "gt_quota_dead"
            q_path = tasks_dir / f"{q_id}.json"
            q_path.write_text(
                json.dumps({
                    "task_id": q_id,
                    "status": "failed",
                    "quota_limited": True,
                    "pending_request": {"prompt": "retry me", "auto_confirm": True},
                }),
                encoding="utf-8",
            )
            with mock.patch.object(ga, "BASE_DIR", root), \
                 mock.patch.object(ms, "_tool_task_start", return_value={"task_id": "gt_retried_99"}) as start_mock:
                dry = ops.retry_quota_tasks(dry_run=True, base_dir=root)
                self.assertEqual(dry["candidates_total"], 1)
                self.assertEqual(dry["retried_count"], 1)
                start_mock.assert_not_called()

                real = ops.retry_quota_tasks(dry_run=False, base_dir=root)
                self.assertEqual(real["retried_count"], 1)
                self.assertEqual(real["retried"][0]["new_task_id"], "gt_retried_99")
                start_mock.assert_called_once()

                again = ops.retry_quota_tasks(dry_run=False, base_dir=root)
                self.assertEqual(again["candidates_total"], 0)
                self.assertEqual(again["retried_count"], 0)


if __name__ == "__main__":
    unittest.main()

"""离线单元测试：agx MCP 任务运行时的无人值守能力（auto_confirm / @file 内联 / 结果落盘与通知）。

运行：/opt/homebrew/bin/python3.12 -m unittest discover -s tests -v
不访问网络；AGX_HOME 指向临时目录，不触碰真实 cookie / 任务账本。
"""
from __future__ import annotations

import atexit
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR.parent / "src"))

# 必须在导入 mcp_server（它会在导入时解析 BASE_DIR）之前设置。
os.environ["AGX_HOME"] = tempfile.mkdtemp(prefix="agx-unattended-test-")
os.environ["AGX_NOTIFY"] = "0"
atexit.register(shutil.rmtree, os.environ["AGX_HOME"], ignore_errors=True)

import mcp_server as ms  # noqa: E402


def _action_card(title: str = "要运行 pytest 吗？", options: list | None = None) -> dict:
    return {
        "kind": "action_card",
        "title": title,
        "warning": "rm -rf build",
        "options": options
        or [
            {"label": "不允许", "value": "不允许", "role": "secondary"},
            {"label": "允许", "value": "允许", "role": "primary"},
        ],
    }


def _write_task(task_id: str, token: str, pending: dict, **extra) -> None:
    doc = {
        "task_id": task_id,
        "status": "running",
        "created_at": ms._utc_now_iso(),
        "updated_at": ms._utc_now_iso(),
        "round_started_ts": 0.0,
        "worker_pid": 0,
        "worker_token": token,
        "conversation_id": "",
        "parent_request_id": "",
        "parent_response_id": "",
        "pending_request": pending,
        "rounds": [],
        "live_thoughts": [],
        "live_statuses": [],
        "live_text_preview": "",
        "errors": [],
    }
    doc.update(extra)
    with ms._task_flock(task_id):
        ms._write_task_unlocked(task_id, doc)


class AutoConfirmChoiceTests(unittest.TestCase):
    def test_prefers_primary_allow_button(self) -> None:
        self.assertEqual(ms._pick_auto_confirm_choice(_action_card()), "允许")

    def test_falls_back_to_first_primary_then_first_option(self) -> None:
        card = _action_card(options=[{"label": "Run it", "value": "run-it", "role": "primary"}])
        self.assertEqual(ms._pick_auto_confirm_choice(card), "run-it")
        card = _action_card(options=[{"label": "A", "value": "a"}])
        self.assertEqual(ms._pick_auto_confirm_choice(card), "a")
        self.assertEqual(ms._pick_auto_confirm_choice({"kind": "action_card", "options": []}), "")


class WorkerLoopTests(unittest.TestCase):
    def _run_worker(self, pending: dict, turns: list[dict]) -> dict:
        task_id = "gt_test_worker"
        token = "token-test"
        _write_task(task_id, token, pending)
        ms._task_log_path(task_id).write_text("", encoding="utf-8")
        calls: list[str] = []

        def fake_stream(prompt, *args, **kwargs):
            calls.append(prompt)
            return turns[len(calls) - 1]

        with mock.patch.object(ms, "_load_auth_or_auto_refresh", return_value=({"logged_in": True}, "cookie")), \
             mock.patch.object(ms.ga, "stream_gemini_turn", side_effect=fake_stream):
            rc = ms.run_detached_worker(task_id, token)
        with ms._task_flock(task_id):
            task = ms._read_task_unlocked(task_id)
        task["_calls"] = calls
        task["_rc"] = rc
        return task

    def test_auto_confirm_submits_allow_and_continues_until_done(self) -> None:
        pending = {"prompt": "跑测试", "timeout": 60, "auto_confirm": True}
        turns = [
            {"ok": True, "summary": {"interactive_prompts": [_action_card()], "conversationId": "c_aaaa00001111",
                                     "requestId": "r_1", "responseId": "p_1"}},
            {"ok": True, "summary": {"text": "ALL TESTS PASSED", "conversationId": "c_aaaa00001111",
                                     "requestId": "r_2", "responseId": "p_2"}},
        ]
        task = self._run_worker(pending, turns)
        self.assertEqual(task["_calls"], ["跑测试", "允许"])
        self.assertEqual(task["status"], "completed")
        self.assertEqual(len(task.get("approvals_auto") or []), 1)
        self.assertEqual(task["approvals_auto"][0]["choice"], "允许")
        self.assertEqual(task["parent_response_id"], "p_2")
        self.assertEqual(task["_rc"], 0)
        # 终态落盘
        self.assertTrue(task.get("result_path"))
        result_file = Path(task["result_path"])
        self.assertTrue(result_file.exists())
        self.assertEqual(result_file.stat().st_mode & 0o777, 0o600)
        content = result_file.read_text(encoding="utf-8")
        self.assertIn("## 回复", content)
        self.assertIn("ALL TESTS PASSED", content)
        self.assertIn("跑测试", content)
        self.assertIn("允许", content)
        # AGX_NOTIFY=0 → 不通知、不标记
        self.assertFalse(task.get("notified"))

    def test_without_auto_confirm_the_154_card_parks_in_needs_approval(self) -> None:
        pending = {"prompt": "跑测试", "timeout": 60, "auto_confirm": False}
        turns = [{"ok": True, "summary": {"interactive_prompts": [_action_card()]}}]
        task = self._run_worker(pending, turns)
        self.assertEqual(task["status"], "needs_approval")
        self.assertEqual(task.get("approvals_auto") or [], [])
        self.assertEqual(len(task["_calls"]), 1)
        self.assertIsNone(task.get("result_path"))

    def test_auto_confirm_stops_at_the_per_task_cap(self) -> None:
        pending = {"prompt": "跑测试", "timeout": 60, "auto_confirm": True}
        turns = [{"ok": True, "summary": {"interactive_prompts": [_action_card()]}}] * (ms.MAX_AUTO_APPROVALS_PER_TASK + 1)
        task = self._run_worker(pending, turns)
        self.assertEqual(len(task.get("approvals_auto") or []), ms.MAX_AUTO_APPROVALS_PER_TASK)
        self.assertEqual(len(task["_calls"]), ms.MAX_AUTO_APPROVALS_PER_TASK + 1)
        self.assertEqual(task["status"], "needs_approval")


class InlineLocalFilesTests(unittest.TestCase):
    def test_project_dir_must_exist(self) -> None:
        with self.assertRaises(ValueError):
            ms._resolve_inline_project_dir("/definitely/not/here")
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(ms._resolve_inline_project_dir(d), Path(d).resolve())

    def test_expands_at_path_against_project_dir(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            Path(d, "notes.txt").write_text("INLINE_CONTENT_42", encoding="utf-8")
            expanded, attached = ms._expand_inline_local_files("请总结 @notes.txt 的内容", Path(d))
            self.assertEqual(len(attached), 1)
            self.assertIn("INLINE_CONTENT_42", expanded)
            self.assertIn("请总结", expanded)


class ResultLandingTests(unittest.TestCase):
    def test_notify_respects_switch_and_runs_osascript_once(self) -> None:
        task = {"task_id": "gt_x", "status": "completed", "display_text": "done\nline2"}
        with mock.patch.dict(os.environ, {"AGX_NOTIFY": "0"}):
            self.assertFalse(ms._notify_task_done(task))
        with mock.patch.dict(os.environ, {"AGX_NOTIFY": "1"}), \
             mock.patch.object(ms.sys, "platform", "darwin"), \
             mock.patch.object(ms.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
            self.assertTrue(ms._notify_task_done(task))
            self.assertEqual(run.call_count, 1)
            script = run.call_args.args[0][-1]
            self.assertIn("agx completed", script)
            self.assertNotIn("\n", script.split('with title')[0])

    def test_notify_passes_untrusted_body_via_argv_not_applescript_source(self) -> None:
        nasty = 'he said "hi" and C:\\path\nnext line'
        task = {"task_id": "gt_x", "status": "completed", "display_text": nasty}
        with mock.patch.dict(os.environ, {"AGX_NOTIFY": "1"}), \
             mock.patch.object(ms.sys, "platform", "darwin"), \
             mock.patch.object(ms.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
            self.assertTrue(ms._notify_task_done(task))
        argv = run.call_args.args[0]
        self.assertEqual(argv[0], "osascript")
        # 正文原样经 argv 传入，绝不拼进 AppleScript 源码
        self.assertEqual(argv[-2], 'he said "hi" and C:\\path next line')
        self.assertEqual(argv[-1], "agx completed")
        script_src = " ".join(str(x) for x in argv[1:-2])
        self.assertNotIn('"', script_src)
        self.assertNotIn("hi", script_src)

    def test_notify_returns_false_when_osascript_fails(self) -> None:
        task = {"task_id": "gt_x", "status": "completed", "display_text": "done"}
        with mock.patch.dict(os.environ, {"AGX_NOTIFY": "1"}), \
             mock.patch.object(ms.sys, "platform", "darwin"), \
             mock.patch.object(ms.subprocess, "run", return_value=mock.Mock(returncode=1)):
            self.assertFalse(ms._notify_task_done(task))

    def test_failed_notify_body_states_failure_and_redacted_reason(self) -> None:
        task = {"task_id": "gt_x", "status": "failed",
                "errors": ["RuntimeError: boom", "__Secure-1PSID=supersecretvalue"]}
        with mock.patch.dict(os.environ, {"AGX_NOTIFY": "1"}), \
             mock.patch.object(ms.sys, "platform", "darwin"), \
             mock.patch.object(ms.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
            self.assertTrue(ms._notify_task_done(task))
        body = run.call_args.args[0][-2]
        self.assertIn("任务失败", body)
        self.assertIn("RuntimeError: boom", body)
        self.assertNotIn("supersecretvalue", body)

    def test_render_marks_down_sections(self) -> None:
        md = ms._render_result_markdown({
            "task_id": "gt_x", "status": "failed", "pending_request": {"prompt": "做嘢"},
            "display_text": "部分结果", "errors": ["E1"],
            "approvals_auto": [{"at": "t", "title": "要运行吗", "choice": "允许"}],
        })
        self.assertIn("## 提示词", md)
        self.assertIn("做嘢", md)
        self.assertIn("## 回复", md)
        self.assertIn("部分结果", md)
        self.assertIn("## 错误", md)
        self.assertIn("E1", md)
        self.assertIn("## 自动放行的确认卡", md)


class TaskStartPlumbingTests(unittest.TestCase):
    def test_start_persists_unattended_flags(self) -> None:
        with tempfile.TemporaryDirectory() as d, \
             mock.patch.object(ms, "_cleanup_expired_tasks"), \
             mock.patch.object(ms, "_load_auth_or_auto_refresh", return_value=({"logged_in": True}, "cookie")), \
             mock.patch.object(ms, "_spawn_detached_worker", return_value=4242):
            view = ms._tool_task_start({
                "prompt": "跑 @notes.txt", "auto_confirm": True,
                "inline_local_files": True, "project_dir": d, "wait_seconds": 0,
            })
        self.assertEqual(view["status"], "running")
        with ms._task_flock(view["task_id"]):
            task = ms._read_task_unlocked(view["task_id"])
        pending = task["pending_request"]
        self.assertTrue(pending["auto_confirm"])
        self.assertTrue(pending["inline_local_files"])
        self.assertEqual(pending["project_dir"], d)

    def test_start_rejects_bad_project_dir_before_creating_a_task(self) -> None:
        with mock.patch.object(ms, "_cleanup_expired_tasks"), \
             mock.patch.object(ms, "_load_auth_or_auto_refresh", return_value=({"logged_in": True}, "cookie")), \
             mock.patch.object(ms, "_spawn_detached_worker") as spawn:
            with self.assertRaises(ValueError):
                ms._tool_task_start({"prompt": "x", "inline_local_files": True, "project_dir": "/nope/missing"})
            spawn.assert_not_called()

    def test_reply_inherits_unattended_flags_from_previous_round(self) -> None:
        task_id = "gt_reply_inherit"
        _write_task(task_id, "tok", {"prompt": "p", "auto_confirm": True, "inline_local_files": True,
                                     "project_dir": "/tmp", "timeout": 60}, status="needs_approval",
                    interactive_prompts=[_action_card()])
        with mock.patch.object(ms, "_load_auth_or_auto_refresh", return_value=({"logged_in": True}, "cookie")), \
             mock.patch.object(ms, "_spawn_detached_worker", return_value=1):
            ms._tool_task_reply({"task_id": task_id, "action_choice": "允许", "user_confirmed": True})
        with ms._task_flock(task_id):
            task = ms._read_task_unlocked(task_id)
        self.assertTrue(task["pending_request"]["auto_confirm"])
        self.assertTrue(task["pending_request"]["inline_local_files"])
        self.assertEqual(task["pending_request"]["project_dir"], "/tmp")

    def test_tool_schema_exposes_the_new_switches(self) -> None:
        tools = {t["name"]: t for t in ms.TOOL_DEFINITIONS}
        props = tools["agx_task_start"]["inputSchema"]["properties"]
        self.assertEqual(props["auto_confirm"]["default"], False)
        self.assertEqual(props["inline_local_files"]["default"], False)
        self.assertIn("project_dir", props)


class PoolAndQuotaTests(unittest.TestCase):
    def setUp(self) -> None:
        with ms._pool_flock():
            ms._write_pool_unlocked([])

    def test_pool_is_fifo_dedup_and_rejects_non_conversation_ids(self) -> None:
        ms._pool_push("c_aaa11112222")
        ms._pool_push("c_aaa11112222")
        ms._pool_push("not-a-conv")
        self.assertEqual(ms._pool_size(), 1)
        ms._pool_push("c_bbb33334444")
        self.assertEqual(ms._pool_pop(), "c_aaa11112222")
        self.assertEqual(ms._pool_pop(), "c_bbb33334444")
        self.assertEqual(ms._pool_pop(), "")

    def _prime_worker(self, pending: dict, turns: list[dict]) -> dict:
        task_id = "gt_pool_prime"
        _write_task(task_id, "tok", pending)
        ms._task_log_path(task_id).write_text("", encoding="utf-8")
        with mock.patch.object(ms, "_load_auth_or_auto_refresh", return_value=({"logged_in": True}, "cookie")), \
             mock.patch.object(ms.ga, "stream_gemini_turn", side_effect=lambda *a, **k: turns[0]):
            ms.run_detached_worker(task_id, "tok")
        with ms._task_flock(task_id):
            return ms._read_task_unlocked(task_id)

    def test_completed_prime_task_pushes_its_conversation_into_the_pool(self) -> None:
        task = self._prime_worker({"prompt": "warm", "pool_prime": True, "timeout": 60},
                                  [{"ok": True, "summary": {"text": "OK", "conversationId": "c_aaaa00001111"}}])
        self.assertEqual(task["status"], "completed")
        self.assertEqual(ms._pool_size(), 1)
        self.assertEqual(ms._pool_pop(), "c_aaaa00001111")

    def test_quota_error_marks_the_task(self) -> None:
        task = self._prime_worker({"prompt": "heavy", "timeout": 60},
                                  [{"ok": False, "summary": {"errors": [{"code": "429", "message": "quota"}]}}])
        self.assertEqual(task["status"], "failed")
        self.assertTrue(task["quota_limited"])
        self.assertTrue(ms._public_task_view(task).get("quota_limited"))

    def test_start_reuses_a_pooled_conversation_when_none_is_given(self) -> None:
        ms._pool_push("c_bbbb00002222")
        with mock.patch.object(ms, "_cleanup_expired_tasks"), \
             mock.patch.object(ms, "_load_auth_or_auto_refresh", return_value=({"logged_in": True}, "cookie")), \
             mock.patch.object(ms, "_spawn_detached_worker", return_value=1):
            view = ms._tool_task_start({"prompt": "real work"})
        self.assertTrue(view.get("pool_conv_reused"))
        with ms._task_flock(view["task_id"]):
            task = ms._read_task_unlocked(view["task_id"])
        self.assertEqual(task["pending_request"]["conversation_target"], "c_bbbb00002222")
        self.assertEqual(ms._pool_size(), 0)

    def test_prepare_spawns_priming_tasks(self) -> None:
        with mock.patch.object(ms, "_cleanup_expired_tasks"), \
             mock.patch.object(ms, "_load_auth_or_auto_refresh", return_value=({"logged_in": True}, "cookie")), \
             mock.patch.object(ms, "_spawn_detached_worker", return_value=1) as spawn:
            result = ms._tool_task_prepare({"count": 2})
            with self.assertRaises(ValueError):
                ms._tool_task_prepare({"count": 9})
        self.assertEqual(len(result["prepared"]), 2)
        self.assertEqual(spawn.call_count, 2)
        with ms._task_flock(result["prepared"][0]["task_id"]):
            task = ms._read_task_unlocked(result["prepared"][0]["task_id"])
        self.assertTrue(task["pending_request"]["pool_prime"])

    def test_tool_list_contains_prepare(self) -> None:
        self.assertIn("agx_task_prepare", {t["name"] for t in ms.TOOL_DEFINITIONS})

    def test_quota_detection_covers_nested_error_shapes(self) -> None:
        # 顶层 code
        self.assertTrue(ms._is_quota_error({"code": "429"}))
        # 顶层 status（Google API 形态）
        self.assertTrue(ms._is_quota_error({"status": "RESOURCE_EXHAUSTED"}))
        # details[].metadata.bard_error_code
        self.assertTrue(ms._is_quota_error({"details": [{"metadata": {"bard_error_code": "1037"}}]}))
        # extensions[].status.details[]
        self.assertTrue(ms._is_quota_error({"extensions": {"status": {"details": [{"metadata": {"bard_error_code": 8}}]}}}))
        # extensions.status.code
        self.assertTrue(ms._is_quota_error({"extensions": {"status": {"code": "RESOURCE_EXHAUSTED"}}}))
        # 非 quota 码 / 非 dict 不误报
        self.assertFalse(ms._is_quota_error({"code": "16"}))
        self.assertFalse(ms._is_quota_error({"message": "no code here"}))
        self.assertFalse(ms._is_quota_error("429"))

    def test_nested_quota_error_marks_the_task(self) -> None:
        task = self._prime_worker(
            {"prompt": "heavy", "timeout": 60},
            [{"ok": False, "summary": {"errors": [
                {"status": "RESOURCE_EXHAUSTED", "message": "quota",
                 "details": [{"metadata": {"bard_error_code": "1037"}}]}]}}],
        )
        self.assertEqual(task["status"], "failed")
        self.assertTrue(task["quota_limited"])

    def test_prepare_with_nonempty_pool_keeps_existing_ids_and_grows_the_pool(self) -> None:
        ms._pool_push("c_aaa100000001")
        ms._pool_push("c_bbb200000002")
        with mock.patch.object(ms, "_cleanup_expired_tasks"), \
             mock.patch.object(ms, "_load_auth_or_auto_refresh", return_value=({"logged_in": True}, "cookie")), \
             mock.patch.object(ms, "_spawn_detached_worker", return_value=1):
            result = ms._tool_task_prepare({"count": 2})
        # 预热任务不吃池：现有会话不被 pop 走
        self.assertEqual(ms._pool_size(), 2)
        for item in result["prepared"]:
            with ms._task_flock(item["task_id"]):
                t = ms._read_task_unlocked(item["task_id"])
            self.assertFalse(t.get("pool_conv_reused"))
        # 预热 worker 完成后新会话入池 → 池增长
        self._prime_worker({"prompt": "warm", "pool_prime": True, "timeout": 60},
                           [{"ok": True, "summary": {"text": "OK", "conversationId": "c_ccc300000003"}}])
        self.assertEqual(ms._pool_size(), 3)
        self.assertEqual(ms._pool_pop(), "c_aaa100000001")  # 仍按 FIFO


class WorkerFailureLandingTests(unittest.TestCase):
    def test_worker_exception_lands_and_notifies_failure(self) -> None:
        task_id = "gt_worker_boom"
        _write_task(task_id, "tok", {"prompt": "跑测试", "timeout": 60})
        ms._task_log_path(task_id).write_text("", encoding="utf-8")
        notified: list[dict] = []

        def fake_stream(*args, **kwargs):
            raise RuntimeError("boom")

        with mock.patch.object(ms, "_load_auth_or_auto_refresh", return_value=({"logged_in": True}, "cookie")), \
             mock.patch.object(ms.ga, "stream_gemini_turn", side_effect=fake_stream), \
             mock.patch.object(ms, "_notify_task_done", side_effect=lambda t: notified.append(dict(t)) or True):
            rc = ms.run_detached_worker(task_id, "tok")
        self.assertEqual(rc, 1)
        with ms._task_flock(task_id):
            task = ms._read_task_unlocked(task_id)
        self.assertEqual(task["status"], "failed")
        self.assertTrue(task.get("result_path"))
        content = Path(task["result_path"]).read_text(encoding="utf-8")
        self.assertIn("failed", content)
        self.assertIn("boom", content)
        self.assertTrue(task.get("notified"))
        self.assertEqual(len(notified), 1)
        self.assertEqual(notified[0]["status"], "failed")
        self.assertIn("boom", "; ".join(notified[0].get("errors") or []))

    def test_reconcile_lands_and_notifies_dead_worker_task(self) -> None:
        task_id = "gt_reconcile_dead"
        _write_task(task_id, "tok", {"prompt": "x"}, worker_pid=0, round_started_ts=0.0)
        with mock.patch.object(ms, "_notify_task_done", return_value=True) as notify:
            with ms._task_flock(task_id):
                t = ms._read_task_unlocked(task_id)
                t = ms._reconcile_task_unlocked(task_id, t)
        self.assertEqual(t["status"], "failed")
        self.assertTrue(t.get("result_path"))
        self.assertTrue(t.get("notified"))
        notify.assert_called_once()


class CookieSelfHealingAndQuotaMatrixTests(unittest.TestCase):
    def test_auto_confirm_reloads_rotated_cookie_before_next_turn(self) -> None:
        task_id = "gt_cookie_rotate"
        _write_task(task_id, "tok", {"prompt": "run", "auto_confirm": True, "timeout": 60})
        ms._task_log_path(task_id).write_text("", encoding="utf-8")

        seen_cookies: list[str] = []
        auth_seq = iter([
            ({"logged_in": True, "at": "at1"}, "cookie_v1"),
            ({"logged_in": True, "at": "at2"}, "cookie_v2"),
        ])
        turns = iter([
            {
                "ok": True,
                "summary": {
                    "text": "need approval",
                    "conversationId": "c_rot1",
                    "requestId": "r1",
                    "responseId": "resp1",
                    "interactive_prompts": [_action_card()],
                },
            },
            {
                "ok": True,
                "summary": {
                    "text": "done with rotated cookie",
                    "conversationId": "c_rot1",
                    "requestId": "r2",
                    "responseId": "resp2",
                    "interactive_prompts": [],
                },
            },
        ])

        def fake_stream(prompt, state, cookie_str, **kwargs):
            seen_cookies.append(cookie_str)
            return next(turns)

        with mock.patch.object(ms, "_load_auth_or_auto_refresh", side_effect=lambda **kw: next(auth_seq)), \
             mock.patch.object(ms.ga, "stream_gemini_turn", side_effect=fake_stream), \
             mock.patch.object(ms, "_notify_task_done", return_value=True):
            rc = ms.run_detached_worker(task_id, "tok")

        self.assertEqual(rc, 0)
        self.assertEqual(seen_cookies, ["cookie_v1", "cookie_v2"])
        with ms._task_flock(task_id):
            task = ms._read_task_unlocked(task_id)
        self.assertEqual(task["status"], "completed")
        self.assertEqual(task["display_text"], "done with rotated cookie")

    def test_auto_confirm_keeps_old_cookie_if_mid_chain_reload_raises(self) -> None:
        task_id = "gt_cookie_reload_err"
        _write_task(task_id, "tok", {"prompt": "run", "auto_confirm": True, "timeout": 60})
        ms._task_log_path(task_id).write_text("", encoding="utf-8")

        seen_cookies: list[str] = []
        calls = {"n": 0}

        def flaky_auth(**kw):
            calls["n"] += 1
            if calls["n"] == 1:
                return ({"logged_in": True}, "cookie_v1")
            raise OSError("transient disk error")

        turns = iter([
            {
                "ok": True,
                "summary": {
                    "text": "step 1",
                    "conversationId": "c_rot2",
                    "interactive_prompts": [_action_card()],
                },
            },
            {
                "ok": True,
                "summary": {"text": "finished", "conversationId": "c_rot2", "interactive_prompts": []},
            },
        ])

        def fake_stream(prompt, state, cookie_str, **kwargs):
            seen_cookies.append(cookie_str)
            return next(turns)

        with mock.patch.object(ms, "_load_auth_or_auto_refresh", side_effect=flaky_auth), \
             mock.patch.object(ms.ga, "stream_gemini_turn", side_effect=fake_stream), \
             mock.patch.object(ms, "_notify_task_done", return_value=True):
            rc = ms.run_detached_worker(task_id, "tok")

        self.assertEqual(rc, 0)
        self.assertEqual(seen_cookies, ["cookie_v1", "cookie_v1"])

    def test_quota_error_table_driven_matrix(self) -> None:
        positive_codes = sorted(ms.ga.QUOTA_ERROR_CODES)
        shapes = [
            lambda c: {"code": c},
            lambda c: {"status": c},
            lambda c: {"details": [{"metadata": {"bard_error_code": c}}]},
            lambda c: {"extensions": {"status": {"code": c}}},
            lambda c: {"extensions": {"status": {"details": [{"metadata": {"bard_error_code": c}}]}}},
        ]
        for code in positive_codes:
            for idx, make_shape in enumerate(shapes):
                with self.subTest(code=code, shape=idx):
                    self.assertTrue(ms._is_quota_error(make_shape(code)))

        negative_cases = [
            None,
            "",
            "RESOURCE_EXHAUSTED",
            {"code": "0"},
            {"code": "16"},
            {"status": "UNAUTHENTICATED"},
            {"details": [{"metadata": {"bard_error_code": "404"}}]},
            {"extensions": {"status": {"details": []}}},
        ]
        for idx, case in enumerate(negative_cases):
            with self.subTest(negative=idx):
                self.assertFalse(ms._is_quota_error(case))


if __name__ == "__main__":
    unittest.main()

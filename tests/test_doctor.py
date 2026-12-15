from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

if not os.environ.get("AGX_HOME"):
    import atexit, shutil

    _tmp_home = tempfile.mkdtemp(prefix="agx-doctor-test-")
    os.environ["AGX_HOME"] = _tmp_home
    atexit.register(shutil.rmtree, _tmp_home, ignore_errors=True)
os.environ.setdefault("AGX_NOTIFY", "0")

import agx_cli as ga
import doctor
import pack as pack_script
import user_config as uc


class DoctorTests(unittest.TestCase):
    def test_cookie_staleness_missing_fresh_and_stale(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cookie.txt"
            missing = doctor.cookie_staleness_info(p, stale_hours=12.0, now_ts=100_000.0)
            self.assertFalse(missing["exists"])
            self.assertTrue(missing["stale"])

            p.write_text("__Secure-1PSID=abc; __Secure-1PSIDTS=def", encoding="utf-8")
            os.chmod(p, 0o600)
            os.utime(p, (100_000.0 - 3600.0, 100_000.0 - 3600.0))
            fresh = doctor.cookie_staleness_info(p, stale_hours=12.0, now_ts=100_000.0)
            self.assertTrue(fresh["exists"])
            self.assertFalse(fresh["stale"])
            self.assertTrue(fresh["permissions_ok"])
            self.assertAlmostEqual(fresh["age_hours"], 1.0, places=2)

            os.chmod(p, 0o644)
            os.utime(p, (100_000.0 - 30 * 3600.0, 100_000.0 - 30 * 3600.0))
            stale = doctor.cookie_staleness_info(p, stale_hours=12.0, now_ts=100_000.0)
            self.assertTrue(stale["stale"])
            self.assertFalse(stale["permissions_ok"])

    def test_run_doctor_offline_healthy_and_missing_cookie(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cookie_file = root / "cookie.txt"
            state_file = root / "session_state.json"
            alma_mcp = root / "alma_mcp.json"
            alma_mcp.write_text(
                json.dumps({"mcpServers": {"agx": {"command": sys.executable, "args": []}}}),
                encoding="utf-8",
            )
            with mock.patch.object(ga, "COOKIE_FILE", cookie_file), \
                 mock.patch.object(ga, "STATE_FILE", state_file), \
                 mock.patch.object(uc, "get_config_dir", return_value=root), \
                 mock.patch.object(uc, "load_effective_config", return_value={"auth": {"authuser": "8"}}):
                # Missing cookie & state -> fail
                bad = doctor.run_doctor(offline=True, alma_mcp_path=alma_mcp)
                self.assertFalse(bad["ok"])
                self.assertEqual(bad["overall"], "fail")

                # Populate valid cookie & state -> ok
                cookie_file.write_text("; ".join(f"{k}=v" for k in ga.CORE_LOGIN_COOKIES), encoding="utf-8")
                os.chmod(cookie_file, 0o600)
                state_file.write_text(
                    json.dumps({"logged_in": True, "authuser": "8", "synced_at": "2026-12-15T00:00:00Z", "available_models": [{"id": "m1"}]}),
                    encoding="utf-8",
                )
                good = doctor.run_doctor(offline=True, alma_mcp_path=alma_mcp)
                self.assertTrue(good["ok"])
                self.assertEqual(good["overall"], "ok")
                by_name = {c["name"]: c for c in good["checks"]}
                self.assertEqual(by_name["cookie"]["status"], "ok")
                self.assertEqual(by_name["session_state"]["status"], "ok")
                self.assertEqual(by_name["alma_mcp"]["status"], "ok")

    def test_pack_check_modules_complete(self) -> None:
        self.assertEqual(pack_script.check_modules_complete(), [])


if __name__ == "__main__":
    unittest.main()

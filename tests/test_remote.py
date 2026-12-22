import contextlib
import copy
import inspect
import io
import json
import unittest
from unittest import mock

from studio_manager import remote
from tests.fake_backend import FakeBackend, group, home, user_record


class DeletePlanTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()

    def test_standard_team_account_is_eligible(self):
        plan = remote.build_delete_plan(self.backend, "demo")
        self.assertTrue(plan["eligible"], plan["blockers"])
        self.assertEqual(plan["uid"], 7103)
        self.assertEqual(plan["groups"], sorted([remote.ACCESS, "projectgroup", remote.TEAM]))
        self.assertEqual(plan["central_key"]["fingerprint"], "SHA256:FAKE-demo")
        self.assertNotIn("PrivateKey", json.dumps(plan))
        self.assertEqual(self.backend.operations, [])

    def test_admin_self_and_original_reserved_are_protected(self):
        admin = remote.build_delete_plan(self.backend, "labadmin")
        self.assertFalse(admin["eligible"])
        self.assertIn("固定管理员", admin["blockers"])
        self.assertIn("当前操作者", admin["blockers"])
        self.assertIn("管理员组", admin["blockers"])
        reserved = remote.build_delete_plan(self.backend, "reserved")
        self.assertFalse(reserved["eligible"])
        self.assertIn("指定保护账户", reserved["blockers"])

    def test_account_alias_is_readable_but_delete_is_blocked(self):
        self.backend.users["labadmin"]["RecordName"].append("Admin Alias")
        detail = remote.user_detail(self.backend, "labadmin")
        self.assertEqual(detail["user"]["uid"], 7101)
        plan = remote.build_delete_plan(self.backend, "labadmin")
        self.assertFalse(plan["eligible"])
        self.assertIn("账户 RecordName 不唯一，拒绝删除身份有歧义的记录", plan["blockers"])

    def test_group_alias_does_not_hide_direct_membership(self):
        self.backend.groups[4]["RecordName"].append("project-alias")
        plan = remote.build_delete_plan(self.backend, "demo")
        self.assertIn("projectgroup", plan["groups"])
        self.assertTrue(plan["eligible"], plan["blockers"])

    def test_system_account_is_protected_even_if_in_team_group(self):
        self.backend.users["daemon"] = user_record("daemon", 400, "GUID-DAEMON")
        self.backend.homes["daemon"] = home("daemon", 400)
        self.backend.groups.append(group("service", 1100, "GROUP-SERVICE"))
        self.backend.groups[2]["GroupMembership"].append("daemon")
        plan = remote.build_delete_plan(self.backend, "daemon")
        self.assertFalse(plan["eligible"])
        self.assertIn("系统或服务账户", plan["blockers"])

    def test_non_team_and_admin_group_members_are_protected(self):
        self.backend.users["plain"] = user_record("plain", 7104, "GUID-PLAIN")
        self.backend.homes["plain"] = home("plain", 7104)
        plan = remote.build_delete_plan(self.backend, "plain")
        self.assertIn("不是独立团队账户", plan["blockers"])
        self.backend.groups[0]["GroupMembership"].append("demo")
        self.backend.groups[0]["GroupMembers"].append("GUID-DEMO")
        plan = remote.build_delete_plan(self.backend, "demo")
        self.assertIn("管理员组", plan["blockers"])

    def test_any_active_use_blocks_without_terminating_it(self):
        cases = [
            {"login_sessions": 1, "processes": 0, "console": False},
            {"login_sessions": 0, "processes": 2, "console": False},
            {"login_sessions": 0, "processes": 0, "console": True},
        ]
        for activity in cases:
            with self.subTest(activity=activity):
                self.backend.activity_data["demo"] = activity
                plan = remote.build_delete_plan(self.backend, "demo")
                self.assertFalse(plan["eligible"])
                self.assertEqual(self.backend.operations, [])

    def test_group_inconsistency_and_nonstandard_home_block(self):
        self.backend.member_overrides[("demo", remote.TEAM)] = False
        plan = remote.build_delete_plan(self.backend, "demo")
        self.assertIn("组记录与有效权限不一致：labmembers", plan["blockers"])
        backend = FakeBackend()
        backend.users["demo"]["NFSHomeDirectory"] = ["/Users/shared"]
        backend.homes["demo"]["path"] = "/Users/shared"
        plan = remote.build_delete_plan(backend, "demo")
        self.assertIn("家目录不是独立的 /Users/用户名", plan["blockers"])

    def test_wrong_host_and_bad_username_fail_closed(self):
        self.backend.host = "another-host.invalid"
        with self.assertRaisesRegex(ValueError, "主机名"):
            remote.build_delete_plan(self.backend, "demo")
        with self.assertRaises(ValueError):
            remote.build_delete_plan(FakeBackend(), "Demo;id")


class DeleteExecutionTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()
        self.plan = remote.build_delete_plan(self.backend, "demo")
        self.expected = copy.deepcopy(self.plan["snapshot"])

    def execute(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            remote.execute_delete(self.backend, self.expected)
        return output.getvalue()

    def test_complete_delete_preserves_and_seals_home(self):
        message = self.execute()
        self.assertNotIn("demo", self.backend.users)
        self.assertNotIn("demo", self.backend.keys)
        self.assertEqual(self.backend.homes["demo"]["uid"], 0)
        self.assertEqual(self.backend.homes["demo"]["gid"], 0)
        self.assertEqual(self.backend.homes["demo"]["mode"], 0o700)
        self.assertEqual(self.backend.files["/Users/demo/重要资料.txt"], "原始内容保持不动")
        self.assertEqual(self.backend.operations, [
            "lock", "group:" + remote.ACCESS, "key", "group:projectgroup",
            "group:" + remote.TEAM, "account", "seal",
        ])
        for row in self.backend.groups:
            self.assertNotIn("demo", row["GroupMembership"])
            self.assertNotIn("GUID-DEMO", row["GroupMembers"])
        self.assertIn("数据保留", message)
        self.assertIn("复用原 UID", message)

    def test_activity_appearing_after_preview_stops_before_writes(self):
        self.backend.activity_data["demo"] = {
            "login_sessions": 1, "processes": 0, "console": False}
        with self.assertRaises(ValueError), contextlib.redirect_stderr(io.StringIO()):
            remote.execute_delete(self.backend, self.expected)
        self.assertEqual(self.backend.operations, ["lock"])
        self.assertIn("demo", self.backend.users)

    def test_changed_identity_or_key_stops_before_writes(self):
        for change in ("identity", "key", "home"):
            with self.subTest(change=change):
                backend = FakeBackend()
                expected = remote.build_delete_plan(backend, "demo")["snapshot"]
                if change == "identity":
                    backend.users["demo"]["GeneratedUID"] = ["GUID-CHANGED"]
                elif change == "key":
                    backend.keys["demo"]["fingerprint"] = "SHA256:CHANGED"
                else:
                    backend.homes["demo"]["ino"] += 1
                with self.assertRaises(ValueError), contextlib.redirect_stderr(io.StringIO()):
                    remote.execute_delete(backend, expected)
                self.assertEqual(backend.operations, ["lock"])
                self.assertIn("demo", backend.users)

    def test_midway_failure_reports_residuals_without_rollback(self):
        self.backend.fail_at = "group:projectgroup"
        errors = io.StringIO()
        with self.assertRaisesRegex(ValueError, "模拟故障"), contextlib.redirect_stderr(errors):
            remote.execute_delete(self.backend, self.expected)
        self.assertIn("demo", self.backend.users)
        self.assertNotIn("demo", self.backend.keys)
        self.assertEqual(self.backend.homes["demo"]["uid"], 7103)
        current = remote.direct_groups("demo", "GUID-DEMO", self.backend.groups)
        self.assertNotIn(remote.ACCESS, current)
        self.assertIn(remote.TEAM, current)
        self.assertIn("删除未完成或结果不明", errors.getvalue())
        self.assertIn("不要盲目重跑", errors.getvalue())
        self.assertNotIn("seal", self.backend.operations)

    def test_uncertain_delete_failure_seals_home_during_recovery(self):
        self.backend.fail_at = "account"
        self.backend.fail_after_write = True
        errors = io.StringIO()
        with self.assertRaisesRegex(ValueError, "写入后故障"), contextlib.redirect_stderr(errors):
            remote.execute_delete(self.backend, self.expected)
        self.assertNotIn("demo", self.backend.users)
        self.assertEqual(self.backend.homes["demo"]["uid"], 0)
        self.assertEqual(self.backend.homes["demo"]["mode"], 0o700)
        self.assertEqual(self.backend.files["/Users/demo/重要资料.txt"], "原始内容保持不动")
        self.assertIn("完整封存状态", errors.getvalue())

    def test_cache_inconsistency_still_seals_after_directory_delete(self):
        def cache_error(user):
            raise ValueError("模拟目录缓存不一致")
        self.backend.account_exists = cache_error
        errors = io.StringIO()
        with self.assertRaisesRegex(ValueError, "缓存"), contextlib.redirect_stderr(errors):
            remote.execute_delete(self.backend, self.expected)
        self.assertNotIn("demo", self.backend.users)
        self.assertEqual(self.backend.homes["demo"]["uid"], 0)
        self.assertIn("完整封存状态", errors.getvalue())

    def test_uncertain_seal_result_is_rechecked_not_blindly_repeated(self):
        self.backend.fail_at = "seal"
        self.backend.fail_after_write = True
        errors = io.StringIO()
        with self.assertRaisesRegex(ValueError, "写入后故障"), contextlib.redirect_stderr(errors):
            remote.execute_delete(self.backend, self.expected)
        self.assertEqual(self.backend.homes["demo"]["uid"], 0)
        self.assertEqual(self.backend.operations.count("seal"), 1)
        self.assertIn("完整封存状态", errors.getvalue())
        self.assertNotIn("严重", errors.getvalue())

    def test_wrong_host_at_execution_stops(self):
        self.backend.host = "unexpected.invalid"
        with self.assertRaises(ValueError), contextlib.redirect_stderr(io.StringIO()):
            remote.execute_delete(self.backend, self.expected)
        self.assertIn("demo", self.backend.users)
        self.assertEqual(self.backend.operations, ["lock"])


class ReadOnlyViewTests(unittest.TestCase):
    def test_list_and_detail_are_safe_and_do_not_write(self):
        backend = FakeBackend()
        backend.users["rootlike"] = user_record("rootlike", 400, "GUID-SYSTEM")
        listing = remote.list_users(backend)
        self.assertIn("demo", [item["user"] for item in listing["users"]])
        self.assertNotIn("rootlike", [item["user"] for item in listing["users"]])
        detail = remote.user_detail(backend, "demo")
        encoded = json.dumps(detail, ensure_ascii=False)
        self.assertIn("SHA256:FAKE-demo", encoded)
        self.assertNotIn("BEGIN", encoded)
        self.assertNotIn("ino", encoded)
        self.assertEqual(backend.operations, [])

    def test_root_phase_converts_disconnect_signals_for_recovery(self):
        backend = FakeBackend()
        expected = remote.build_delete_plan(backend, "demo")["snapshot"]
        request = {"user": "demo", "expected": expected}
        with mock.patch.object(remote.os, "getuid", return_value=0), \
             mock.patch.object(remote.os, "geteuid", return_value=0), \
             mock.patch.object(remote.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(backend, "validate_sudo_identity", return_value=remote.ADMIN, create=True), \
             mock.patch.object(remote.signal, "signal") as signal_handler, \
             mock.patch.object(remote, "execute_delete") as execute:
            remote.delete_root(backend, request)
        self.assertEqual(signal_handler.call_count, 2)
        execute.assert_called_once_with(backend, expected)

    def test_real_backend_run_returns_stdout(self):
        completed = mock.Mock(returncode=0, stdout=b"plist-or-status")
        with mock.patch.object(remote.subprocess, "run", return_value=completed) as run:
            output = remote.RealBackend().run("/usr/bin/example", "fixed-arg")
        self.assertEqual(output, b"plist-or-status")
        self.assertFalse(run.call_args.kwargs.get("shell", False))

    def test_account_delete_uses_directory_record_not_home_removing_utility(self):
        source = inspect.getsource(remote.RealBackend.delete_account)
        self.assertIn("dscl", source)
        self.assertIn('"-delete"', source)
        self.assertNotIn("sysadminctl", source)


if __name__ == "__main__":
    unittest.main()

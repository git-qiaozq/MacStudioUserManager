"""独立复核问题的离线回归；不调用 sudo、SSH 或真实账户命令。"""
import base64
import contextlib
import io
import json
import unittest
from types import SimpleNamespace
from unittest import mock

from studio_manager import cli, remote
from tests.fake_backend import FakeBackend, group, user_record


class SudoFakeBackend(FakeBackend, remote.RealBackend):
    """继承生产 sudo 校验方法，系统状态仍全部由内存后端提供。"""


class IdentityConflictTests(unittest.TestCase):
    def test_duplicate_uid_and_guid_are_independent_blockers(self):
        for field in ("uid", "guid"):
            with self.subTest(field=field):
                backend = FakeBackend()
                other = user_record("other", 7104, "GUID-OTHER")
                if field == "uid":
                    other["UniqueID"] = ["7103"]
                else:
                    other["GeneratedUID"] = ["GUID-DEMO"]
                backend.users["other"] = other
                plan = remote.build_delete_plan(backend, "demo")
                self.assertFalse(plan["eligible"])
                expected = "UID 与其他账户记录重复：other" if field == "uid" else \
                    "GUID 与其他账户记录重复：other"
                self.assertIn(expected, plan["blockers"])

    def test_home_shared_with_reserved_is_blocked(self):
        backend = FakeBackend()
        backend.users["demo"]["NFSHomeDirectory"] = ["/Users/reserved"]
        backend.homes["demo"]["path"] = "/Users/reserved"
        plan = remote.build_delete_plan(backend, "demo")
        self.assertFalse(plan["eligible"])
        self.assertTrue(any("家目录与其他账户共用或嵌套：reserved" in blocker
                            for blocker in plan["blockers"]))

    def test_duplicate_directory_record_is_blocked(self):
        backend = FakeBackend()
        duplicate = user_record("demo", 7104, "GUID-DUPLICATE")
        backend.users["duplicate"] = duplicate
        plan = remote.build_delete_plan(backend, "demo")
        self.assertIn("目录中同名账户记录数量异常", plan["blockers"])

    def test_pwd_forward_reverse_name_uid_gid_and_home_must_match(self):
        base = dict(pw_name="demo", pw_uid=7103, pw_gid=20, pw_dir="/Users/demo")
        cases = [
            ("forward", {**base, "pw_name": "wrong"}, "pwd 用户名或 UID"),
            ("reverse", {**base, "pw_uid": 7104}, "pwd 用户名或 UID"),
            ("forward", {**base, "pw_gid": 0}, "pwd 主组"),
            ("reverse", {**base, "pw_dir": "/Users/reserved"}, "pwd 家目录"),
        ]
        for side, value, message in cases:
            with self.subTest(side=side, value=value):
                backend = FakeBackend()
                if side == "forward":
                    backend.pwd_forward_overrides["demo"] = SimpleNamespace(**value)
                else:
                    backend.pwd_reverse_overrides[7103] = SimpleNamespace(**value)
                plan = remote.build_delete_plan(backend, "demo")
                self.assertFalse(plan["eligible"])
                self.assertTrue(any(message in blocker for blocker in plan["blockers"]))


class NestedGroupTests(unittest.TestCase):
    def nested_backend(self):
        backend = FakeBackend()
        backend.groups.append(group("everyone", 12, "GUID-EVERYONE"))
        lp = group("_lpoperator", 100, "GUID-LPOPERATOR")
        lp["NestedGroups"] = ["GROUP-PROJECT"]
        backend.groups.append(lp)
        sharepoint = group("com.apple.sharepoint.group.1", 701, "GUID-SHAREPOINT")
        sharepoint["NestedGroups"] = ["GUID-EVERYONE"]
        backend.groups.append(sharepoint)
        return backend

    def test_verified_nested_groups_converge_and_full_delete_succeeds(self):
        backend = self.nested_backend()
        plan = remote.build_delete_plan(backend, "demo")
        self.assertTrue(plan["eligible"], plan["blockers"])
        self.assertIn("_lpoperator", plan["snapshot"]["effective_groups"])
        self.assertIn("com.apple.sharepoint.group.1", plan["snapshot"]["effective_groups"])
        with contextlib.redirect_stdout(io.StringIO()):
            remote.execute_delete(backend, plan["snapshot"])
        self.assertNotIn("demo", backend.users)
        self.assertEqual(backend.homes["demo"]["mode"], 0o700)

    def test_unknown_effective_gid_is_not_whitelisted(self):
        backend = self.nested_backend()
        backend.effective_overrides["demo"] = backend.effective_gids("demo") | {999}
        plan = remote.build_delete_plan(backend, "demo")
        self.assertFalse(plan["eligible"])
        self.assertTrue(any("未知权限" in blocker for blocker in plan["blockers"]))

    def test_nested_graph_change_during_delete_stops(self):
        backend = self.nested_backend()
        expected = remote.build_delete_plan(backend, "demo")["snapshot"]
        def change_graph(item, changed):
            if changed == remote.ACCESS:
                item.groups[-2]["NestedGroups"] = ["GUID-EVERYONE"]
                item.after_group_change = None
        backend.after_group_change = change_graph
        with self.assertRaises(ValueError), contextlib.redirect_stderr(io.StringIO()):
            remote.execute_delete(backend, expected)
        self.assertIn("demo", backend.users)
        self.assertNotIn("account", backend.operations)


class PrivilegeRecheckTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()
        self.expected = remote.build_delete_plan(self.backend, "demo")["snapshot"]

    def execute_expect_stop(self):
        errors = io.StringIO()
        with self.assertRaises(ValueError), contextlib.redirect_stderr(errors), \
                contextlib.redirect_stdout(io.StringIO()):
            remote.execute_delete(self.backend, self.expected)
        self.assertIn("demo", self.backend.users)
        self.assertNotIn("account", self.backend.operations)
        return errors.getvalue()

    def test_new_admin_after_ssh_revocation_stops_before_key_or_account_delete(self):
        def add_admin(backend, changed):
            if changed == remote.ACCESS:
                backend.groups[0]["GroupMembership"].append("demo")
                backend.groups[0]["GroupMembers"].append("GUID-DEMO")
                backend.after_group_change = None
        self.backend.after_group_change = add_admin
        self.execute_expect_stop()
        self.assertIn("demo", self.backend.keys)
        self.assertIn("demo", self.backend.groups[0]["GroupMembership"])

    def test_dsmemberutil_reporting_ssh_after_revocation_stops(self):
        def stale_ssh(backend, changed):
            if changed == remote.ACCESS:
                backend.member_overrides[("demo", remote.ACCESS)] = True
                backend.after_group_change = None
        self.backend.after_group_change = stale_ssh
        self.execute_expect_stop()
        self.assertIn("demo", self.backend.keys)
        self.assertIn(remote.TEAM, remote.direct_groups("demo", "GUID-DEMO", self.backend.groups))

    def test_activity_after_team_removal_stops_before_directory_delete(self):
        def add_activity(backend, changed):
            if changed == remote.TEAM:
                backend.activity_data["demo"] = {
                    "login_sessions": 1, "processes": 0, "console": False}
                backend.after_group_change = None
        self.backend.after_group_change = add_activity
        self.execute_expect_stop()
        self.assertNotIn(remote.TEAM, remote.direct_groups("demo", "GUID-DEMO", self.backend.groups))
        self.assertEqual(self.backend.homes["demo"]["uid"], 7103)

    def test_new_admin_just_before_team_removal_stops(self):
        def add_admin_late(backend, changed):
            if changed == "projectgroup":
                backend.groups[0]["GroupMembership"].append("demo")
                backend.groups[0]["GroupMembers"].append("GUID-DEMO")
                backend.after_group_change = None
        self.backend.after_group_change = add_admin_late
        self.execute_expect_stop()
        self.assertIn(remote.TEAM, remote.direct_groups("demo", "GUID-DEMO", self.backend.groups))


class RecoveryGuardTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()
        self.expected = remote.build_delete_plan(self.backend, "demo")["snapshot"]

    def test_lock_failure_with_disappearing_record_never_seals(self):
        self.backend.fail_at = "lock"
        del self.backend.users["demo"]
        errors = io.StringIO()
        with self.assertRaisesRegex(ValueError, "模拟故障"), contextlib.redirect_stderr(errors):
            remote.execute_delete(self.backend, self.expected)
        self.assertEqual(self.backend.homes["demo"]["uid"], 7103)
        self.assertNotIn("seal", self.backend.operations)
        self.assertIn("本次未尝试删除记录", errors.getvalue())

    def test_recovery_must_reacquire_lock_before_sealing(self):
        original_lock = self.backend.lock
        calls = {"count": 0}
        @contextlib.contextmanager
        def flaky_lock():
            calls["count"] += 1
            if calls["count"] > 1:
                raise ValueError("模拟恢复锁失败")
            with original_lock():
                yield
        self.backend.lock = flaky_lock
        self.backend.fail_at = "account"
        self.backend.fail_after_write = True
        errors = io.StringIO()
        with self.assertRaisesRegex(ValueError, "写入后故障"), contextlib.redirect_stderr(errors):
            remote.execute_delete(self.backend, self.expected)
        self.assertNotIn("demo", self.backend.users)
        self.assertEqual(self.backend.homes["demo"]["uid"], 7103)
        self.assertNotIn("seal", self.backend.operations)
        self.assertIn("封存未确认", errors.getvalue())

    def test_wrong_mode_or_acl_after_seal_is_never_success(self):
        cases = [(0o755, None), (0o700, ["0: group:everyone allow read"])]
        for mode, acl in cases:
            with self.subTest(mode=oct(mode), acl=acl):
                backend = FakeBackend()
                expected = remote.build_delete_plan(backend, "demo")["snapshot"]
                backend.seal_mode = mode
                backend.seal_acl = acl
                stdout, stderr = io.StringIO(), io.StringIO()
                with self.assertRaises(ValueError), contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    remote.execute_delete(backend, expected)
                self.assertNotIn("已删除独立团队账户", stdout.getvalue())
                self.assertIn("封存未确认", stderr.getvalue())
                self.assertNotIn("完整封存状态", stderr.getvalue())
                self.assertEqual(backend.operations.count("seal"), 1)

    def test_uid_reuse_before_recovery_blocks_sealing(self):
        del self.backend.users["demo"]
        self.backend.users["other"] = user_record("other", 7103, "GUID-OTHER")
        state = {"removed_groups": [], "key_removed": True, "delete_attempted": True,
                 "account_deleted": False, "home_sealed": False}
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            remote.recover_delete(self.backend, self.expected, state)
        self.assertEqual(self.backend.homes["demo"]["uid"], 7103)
        self.assertNotIn("seal", self.backend.operations)
        self.assertIn("原 UID 已被其他目录记录复用", errors.getvalue())


class ActivityParsingTests(unittest.TestCase):
    def backend_with_ps(self, ps_output):
        backend = remote.RealBackend()
        def run(*args, **kwargs):
            if args[0] == "/usr/bin/who":
                return b"demo console Dec 22 12:00\n"
            if args[0] == "/bin/ps":
                return ps_output
            if args[0] == "/usr/bin/stat":
                return b"labadmin\n"
            raise AssertionError(args)
        backend.run = run
        return backend

    def test_real_activity_checks_effective_and_real_uid(self):
        backend = self.backend_with_ps(b"7101 7101 81 1 81 ??\n7103 0 82 1 82 ??\n0 7103 83 1 83 ??\n7104 7104 84 1 84 ??\n")
        activity = backend.activity("demo", 7103)
        self.assertEqual(activity["login_sessions"], 1)
        self.assertEqual(activity["processes"], 2)
        self.assertFalse(activity["console"])

    def test_malformed_ps_output_is_rejected(self):
        outputs = [b"", b"not-a-number\n", b"1 2 3\n", b"-1 2\n",
                   b"4294967295 0 82 1 82 ??\n", b"1 x 82 1 82 ??\n", b"7103 7103 x 1 82 ??\n"]
        for output in outputs:
            with self.subTest(output=output):
                with self.assertRaises(ValueError):
                    self.backend_with_ps(output).activity("demo", 7103)


class SshViewConsistencyTests(unittest.TestCase):
    def test_list_and_detail_share_effective_ssh_semantics(self):
        backend = FakeBackend()
        # 非直接但有效的嵌套授权在只读视图中仍表示有效放行。
        backend.groups[3]["GroupMembership"].remove("demo")
        backend.groups[3]["GroupMembers"].remove("GUID-DEMO")
        backend.effective_overrides["demo"] = {20, 1001, 1002, 1003}
        listing = remote.list_users(backend)
        detail = remote.user_detail(backend, "demo")
        item = next(item for item in listing["users"] if item["user"] == "demo")
        self.assertTrue(item["ssh_access"])
        self.assertEqual(item["ssh_status"], "放行")
        self.assertEqual(detail["user"]["ssh_status"], "放行")

    def test_list_and_detail_both_fail_closed_on_ssh_check_mismatch(self):
        backend = FakeBackend()
        backend.member_overrides[("demo", remote.ACCESS)] = False
        listing = remote.list_users(backend)
        detail = remote.user_detail(backend, "demo")
        item = next(item for item in listing["users"] if item["user"] == "demo")
        self.assertEqual(item["ssh_status"], "异常")
        self.assertEqual(detail["user"]["ssh_status"], "异常")
        self.assertFalse(item["ssh_access"])
        self.assertFalse(detail["user"]["ssh_access"])


class SudoArgvToEntryTests(unittest.TestCase):
    def capture_real_sudo_argv(self):
        backend = FakeBackend()
        with contextlib.ExitStack() as stack:
            for stream in (remote.sys.stdin, remote.sys.stderr):
                stack.enter_context(mock.patch.object(stream, "isatty", return_value=True))
            stdout = mock.Mock()
            stdout.isatty.return_value = True
            stack.enter_context(mock.patch.object(remote.sys, "stdout", stdout))
            terminal = stack.enter_context(mock.patch.object(remote, "private_terminal"))
            terminal.return_value.__enter__.return_value = 0
            stack.enter_context(mock.patch.object(remote, "confirmation"))
            stack.enter_context(mock.patch.object(remote.sys, "argv", ["-c", "SOURCE-CODE"]))
            execv = stack.enter_context(mock.patch.object(remote.os, "execv"))
            remote.delete_apply(backend, {"user": "demo"})
        path, argv = execv.call_args.args
        self.assertEqual(path, "/usr/bin/sudo")
        self.assertEqual(argv[:4], ["sudo", "-k", "--", "/usr/bin/python3"])
        self.assertNotIn("/usr/bin/env", argv)
        self.assertEqual(argv[4:8], ["-I", "-B", "-S", "-c"])
        request = json.loads(base64.b64decode(argv[-1]).decode())
        self.assertEqual(request["phase"], "root")
        self.assertNotIn("sudo_user", request)
        return argv

    def run_root_entry(self, argv, environment, forward, reverse, execute):
        backend = SudoFakeBackend()
        invoking_method = remote.RealBackend.invoking_user
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(remote, "execute_delete", new=execute))
            stack.enter_context(mock.patch.object(remote, "RealBackend", return_value=backend))
            stack.enter_context(mock.patch.object(remote.os, "getuid", return_value=0))
            stack.enter_context(mock.patch.object(remote.os, "geteuid", return_value=0))
            stack.enter_context(mock.patch.object(remote.sys.stdin, "isatty", return_value=True))
            stack.enter_context(mock.patch.object(remote.sys, "argv", ["-c", *argv[-2:]]))
            stack.enter_context(mock.patch.object(remote.signal, "signal"))
            stack.enter_context(mock.patch.dict(remote.os.environ, environment, clear=True))
            stack.enter_context(mock.patch.object(remote.pwd, "getpwnam", return_value=forward))
            stack.enter_context(mock.patch.object(remote.pwd, "getpwuid", return_value=reverse))
            remote.entry()
            invoking = invoking_method(backend)
            sanitized = dict(remote.os.environ)
        return backend, invoking, sanitized

    def test_real_argv_reaches_root_entry_with_missing_wrong_and_valid_sudo_identities(self):
        argv = self.capture_real_sudo_argv()
        admin = SimpleNamespace(pw_name=remote.ADMIN, pw_uid=7101)
        cases = [
            ({}, admin, admin, False, "缺少 sudo"),
            ({"SUDO_USER": remote.ADMIN}, admin, admin, False, "缺少 sudo"),
            ({"SUDO_USER": "other", "SUDO_UID": "7101"},
             SimpleNamespace(pw_name="other", pw_uid=7101),
             SimpleNamespace(pw_name="other", pw_uid=7101), False, "指定管理员"),
            ({"SUDO_USER": remote.ADMIN, "SUDO_UID": "7101"}, admin,
             SimpleNamespace(pw_name=remote.ADMIN, pw_uid=7102), False, "正反映射"),
            ({"SUDO_USER": remote.ADMIN, "SUDO_UID": "7101", "UNTRUSTED": "discard"},
             admin, admin, True, None),
        ]
        for environment, forward, reverse, succeeds, message in cases:
            with self.subTest(environment=environment, succeeds=succeeds):
                execute = mock.Mock()
                if succeeds:
                    backend, invoking, sanitized = self.run_root_entry(
                        argv, environment, forward, reverse, execute)
                    execute.assert_called_once()
                    self.assertEqual(backend._validated_sudo_user, remote.ADMIN)
                    self.assertNotIn("SUDO_USER", sanitized)
                    self.assertNotIn("SUDO_UID", sanitized)
                    self.assertNotIn("UNTRUSTED", sanitized)
                    self.assertEqual(sanitized["HOME"], "/var/root")
                    self.assertEqual(invoking, remote.ADMIN)
                else:
                    with self.assertRaises(SystemExit) as stopped:
                        self.run_root_entry(argv, environment, forward, reverse, execute)
                    self.assertIn(message, str(stopped.exception))
                    execute.assert_not_called()


class ArgparseAbbreviationTests(unittest.TestCase):
    def test_subcommands_reject_long_option_abbreviations(self):
        for argv in (["delete", "demo", "--a"], ["add", "--a"],
                     ["detail", "demo", "--j"], ["list", "--j"]):
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit) as stopped, \
                        contextlib.redirect_stderr(io.StringIO()):
                    cli.parser().parse_args(argv)
                self.assertEqual(stopped.exception.code, 2)


if __name__ == "__main__":
    unittest.main()

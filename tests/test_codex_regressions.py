"""Codex 复验三项 P1 的隔离回归；不使用真实账户、提权或远端写入。"""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from studio_manager import remote
from tests.fake_backend import FakeBackend, user_record

ROOT = Path(__file__).resolve().parent.parent


class HomeIdentityConflictTests(unittest.TestCase):
    def plan_for_reserved_home(self, other_home, configure=None):
        backend = FakeBackend()
        backend.users["reserved"]["NFSHomeDirectory"] = [other_home]
        if configure:
            configure(backend)
        return backend, remote.build_delete_plan(backend, "demo")

    def test_firmlink_alias_and_missing_nested_paths_are_blocked(self):
        paths = [
            "/System/Volumes/Data/Users/demo",
            "/System/Volumes/Data/Users/demo/missing/child",
            "/Users/demo/other",
            "/Users/demo",
            "/Users",
        ]
        for path in paths:
            with self.subTest(path=path):
                _, plan = self.plan_for_reserved_home(path)
                self.assertFalse(plan["eligible"])
                self.assertTrue(any("家目录与其他账户共用或嵌套：reserved" in blocker
                                    for blocker in plan["blockers"]), plan["blockers"])

    def test_symlink_alias_conflict_is_blocked_but_independent_symlink_is_allowed(self):
        _, conflict = self.plan_for_reserved_home(
            "/Users/reserved-alias", lambda b: b.home_symlinks.update({"/Users/reserved-alias": "/Users/demo"}))
        self.assertFalse(conflict["eligible"])
        self.assertTrue(any("符号链接/别名" in blocker for blocker in conflict["blockers"]))
        _, independent = self.plan_for_reserved_home(
            "/Users/reserved-alias", lambda b: b.home_symlinks.update({"/Users/reserved-alias": "/Users/reserved"}))
        self.assertTrue(independent["eligible"], independent["blockers"])

    def test_normal_siblings_and_missing_independent_subdirectories_are_not_false_positives(self):
        for path in ("/System/Volumes/Data/Users/reserved", "/Users/demo-other",
                     "/Users/reserved/missing-child"):
            with self.subTest(path=path):
                backend, plan = self.plan_for_reserved_home(path)
                self.assertTrue(plan["eligible"], plan["blockers"])
                with contextlib.redirect_stdout(io.StringIO()):
                    remote.execute_delete(backend, plan["snapshot"])
                self.assertNotIn("demo", backend.users)

    def test_resolution_errors_and_dangling_links_fail_closed(self):
        def io_error(backend):
            backend.home_path_errors["/Users/reserved/error"] = "模拟路径 I/O 错误"
        _, plan = self.plan_for_reserved_home("/Users/reserved/error", io_error)
        self.assertFalse(plan["eligible"])
        self.assertTrue(any("家目录实际路径核查异常" in blocker for blocker in plan["blockers"]))
        _, dangling = self.plan_for_reserved_home(
            "/Users/broken", lambda b: b.home_symlinks.update({"/Users/broken": "/Users/missing"}))
        self.assertFalse(dangling["eligible"])
        self.assertTrue(any("家目录实际路径核查异常" in blocker for blocker in dangling["blockers"]))


class RealPathChainTests(unittest.TestCase):
    def test_production_lstat_stat_chain_handles_alias_nesting_and_independence(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as temporary:
            base = Path(temporary)
            target = base / "target"
            sibling = base / "sibling"
            target.mkdir()
            sibling.mkdir()
            alias = base / "alias"
            alias.symlink_to(target, target_is_directory=True)
            backend = remote.RealBackend()
            conflict = remote.home_conflict_reason(backend, str(target), str(alias))
            self.assertIsNotNone(conflict)
            nested = remote.home_conflict_reason(backend, str(target), str(target / "missing"))
            self.assertIsNotNone(nested)
            independent = remote.home_conflict_reason(backend, str(target), str(sibling))
            self.assertIsNone(independent)
            dangling = base / "dangling"
            dangling.symlink_to(base / "missing", target_is_directory=True)
            with self.assertRaises(ValueError):
                backend.path_chain(str(dangling))


class DeleteAttemptBoundaryTests(unittest.TestCase):
    def test_disappearance_during_last_validation_never_marks_or_seals(self):
        backend = FakeBackend()
        expected = remote.build_delete_plan(backend, "demo")["snapshot"]
        def disappear(item):
            del item.users["demo"]
        backend.before_validate_delete = disappear
        errors = io.StringIO()
        with self.assertRaisesRegex(ValueError, "最后读取"), contextlib.redirect_stderr(errors):
            remote.execute_delete(backend, expected)
        self.assertNotIn("account", backend.operations)
        self.assertNotIn("seal", backend.operations)
        self.assertEqual(backend.homes["demo"]["uid"], 7103)
        self.assertIn("本次未尝试删除记录", errors.getvalue())

    def test_actual_delete_method_has_no_hidden_last_read(self):
        import inspect
        delete_source = inspect.getsource(remote.RealBackend.delete_account)
        validate_source = inspect.getsource(remote.RealBackend.validate_delete_account)
        self.assertNotIn("user_record", delete_source)
        self.assertIn("user_record", validate_source)
        self.assertIn('"-delete"', delete_source)


class SealIdentityRecheckTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()
        self.expected = remote.build_delete_plan(self.backend, "demo")["snapshot"]

    def execute_with_takeover(self, hook_name, mutate):
        setattr(self.backend, hook_name, mutate)
        stdout, stderr = io.StringIO(), io.StringIO()
        with self.assertRaises(ValueError), contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            remote.execute_delete(self.backend, self.expected)
        self.assertNotIn("已删除独立团队账户", stdout.getvalue())
        self.assertNotIn("完整封存状态", stderr.getvalue())
        return stderr.getvalue()

    def test_uid_guid_and_home_takeover_after_delete_stop_before_seal(self):
        cases = [
            ("uid", lambda b: b.users.update(other=user_record("other", 7103, "GUID-OTHER"))),
            ("guid", lambda b: b.users.update(other=user_record("other", 7104, "GUID-DEMO"))),
            ("home", lambda b: b.users["reserved"].__setitem__(
                "NFSHomeDirectory", ["/System/Volumes/Data/Users/demo"])),
        ]
        for label, mutate in cases:
            with self.subTest(label=label):
                self.setUp()
                error = self.execute_with_takeover("after_account_delete", mutate)
                self.assertIn("封存未确认", error)
                self.assertNotIn("seal", self.backend.operations)
                self.assertEqual(self.backend.homes["demo"]["uid"], 7103)

    def test_alias_takeover_after_seal_is_not_reported_as_success(self):
        def mutate(backend):
            backend.users["reserved"]["NFSHomeDirectory"] = ["/Users/demo/other"]
        error = self.execute_with_takeover("after_seal", mutate)
        self.assertIn("封存未确认", error)
        self.assertEqual(self.backend.homes["demo"]["mode"], 0o700)

    def test_uid_guid_and_same_name_takeover_after_seal_are_not_success(self):
        cases = [
            ("uid", lambda b: b.users.update(other=user_record("other", 7103, "GUID-OTHER")),
             "原 UID 已被其他目录记录复用"),
            ("guid", lambda b: b.users.update(other=user_record("other", 7104, "GUID-DEMO")),
             "原 GUID 已被其他目录记录复用"),
            ("name", lambda b: b.users.update(reborn=user_record("demo", 7104, "GUID-REBORN")),
             "账户仍存在或状态未知"),
        ]
        for label, mutate, message in cases:
            with self.subTest(label=label):
                self.setUp()
                error = self.execute_with_takeover("after_seal", mutate)
                self.assertIn(message, error)

    def test_final_readback_also_detects_late_uid_takeover(self):
        original = remote.deleted_identity_matches
        calls = {"count": 0}
        def checked(backend, expected):
            calls["count"] += 1
            if calls["count"] == 3:
                backend.users["other"] = user_record("other", 7103, "GUID-OTHER")
            return original(backend, expected)
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(remote, "deleted_identity_matches", side_effect=checked), \
                self.assertRaises(ValueError), contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            remote.execute_delete(self.backend, self.expected)
        self.assertGreaterEqual(calls["count"], 3)
        self.assertNotIn("已删除独立团队账户", stdout.getvalue())
        self.assertIn("原 UID 已被其他目录记录复用", stderr.getvalue())
        self.assertNotIn("完整封存状态", stderr.getvalue())

    def test_recovery_postseal_readback_rechecks_takeover(self):
        del self.backend.users["demo"]
        def mutate(backend):
            backend.users["reserved"]["NFSHomeDirectory"] = ["/System/Volumes/Data/Users/demo"]
        self.backend.after_seal = mutate
        state = {"removed_groups": [], "key_removed": True, "delete_attempted": True,
                 "account_deleted": False, "home_sealed": False}
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            remote.recover_delete(self.backend, self.expected, state)
        self.assertFalse(state["home_sealed"])
        self.assertIn("封存未确认", errors.getvalue())
        self.assertNotIn("完整封存状态", errors.getvalue())


if __name__ == "__main__":
    unittest.main()

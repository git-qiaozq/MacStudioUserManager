"""逐跳符号链接与真实祖先链回归；仅使用内存账户和项目内临时目录。"""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from studio_manager import remote
from tests.fake_backend import FakeBackend

ROOT = Path(__file__).resolve().parent.parent


def add_virtual_child(backend, parent):
    child = dict(backend.homes[parent])
    child["path"] = backend.homes[parent]["path"] + "/other"
    child["ino"] += 100
    backend.homes[parent + "_child"] = child


class SymlinkAccountRegressionTests(unittest.TestCase):
    def dangerous_backend(self, missing):
        backend = FakeBackend()
        add_virtual_child(backend, "demo")
        backend.home_symlinks["/Users/alias"] = "/Users/demo/other"
        backend.users["reserved"]["NFSHomeDirectory"] = [
            "/Users/alias/missing" if missing else "/Users/alias"]
        return backend

    def test_existing_child_and_missing_tail_are_blocked_before_any_write(self):
        for missing in (False, True):
            with self.subTest(missing=missing):
                backend = FakeBackend()
                expected = remote.build_delete_plan(backend, "demo")["snapshot"]
                add_virtual_child(backend, "demo")
                backend.home_symlinks["/Users/alias"] = "/Users/demo/other"
                backend.users["reserved"]["NFSHomeDirectory"] = [
                    "/Users/alias/missing" if missing else "/Users/alias"]
                plan = remote.build_delete_plan(backend, "demo")
                self.assertFalse(plan["eligible"], plan["blockers"])
                errors = io.StringIO()
                with self.assertRaises(ValueError), contextlib.redirect_stderr(errors):
                    remote.execute_delete(backend, expected)
                self.assertEqual(backend.operations, ["lock"])
                self.assertIn("demo", backend.users)
                self.assertNotIn("seal", backend.operations)
                self.assertEqual(backend.homes["demo"]["uid"], 7103)

    def test_recovery_never_seals_for_existing_child_or_missing_tail_conflict(self):
        for missing in (False, True):
            with self.subTest(missing=missing):
                backend = self.dangerous_backend(missing)
                expected_home = dict(backend.homes["demo"])
                expected = remote.build_delete_plan(FakeBackend(), "demo")["snapshot"]
                del backend.users["demo"]
                state = {"removed_groups": [], "key_removed": True, "delete_attempted": True,
                         "account_deleted": False, "home_sealed": False}
                errors = io.StringIO()
                with contextlib.redirect_stderr(errors):
                    remote.recover_delete(backend, expected, state)
                self.assertFalse(state["home_sealed"])
                self.assertNotIn("seal", backend.operations)
                self.assertEqual(backend.homes["demo"]["uid"], expected_home["uid"])
                self.assertIn("封存未确认", errors.getvalue())
                self.assertNotIn("完整封存状态", errors.getvalue())

    def test_relative_multihop_intermediate_and_loop_links(self):
        backend = FakeBackend()
        add_virtual_child(backend, "demo")
        backend.home_symlinks.update({"/Users/alias1": "alias2", "/Users/alias2": "demo/other"})
        backend.users["reserved"]["NFSHomeDirectory"] = ["/Users/alias1"]
        plan = remote.build_delete_plan(backend, "demo")
        self.assertFalse(plan["eligible"])
        backend.users["reserved"]["NFSHomeDirectory"] = ["/Users/alias1/missing"]
        plan = remote.build_delete_plan(backend, "demo")
        self.assertFalse(plan["eligible"])
        backend.home_symlinks.update({"/Users/loop-a": "loop-b", "/Users/loop-b": "loop-a"})
        backend.users["reserved"]["NFSHomeDirectory"] = ["/Users/loop-a"]
        plan = remote.build_delete_plan(backend, "demo")
        self.assertFalse(plan["eligible"])
        self.assertTrue(any("核查异常" in blocker for blocker in plan["blockers"]))

    def test_independent_sibling_symlink_still_completes(self):
        backend = FakeBackend()
        add_virtual_child(backend, "reserved")
        backend.home_symlinks["/Users/alias"] = "../Users/reserved/other"
        backend.users["reserved"]["NFSHomeDirectory"] = ["/Users/alias"]
        plan = remote.build_delete_plan(backend, "demo")
        self.assertTrue(plan["eligible"], plan["blockers"])
        with contextlib.redirect_stdout(io.StringIO()):
            remote.execute_delete(backend, plan["snapshot"])
        self.assertNotIn("demo", backend.users)
        self.assertEqual(backend.homes["demo"]["mode"], 0o700)


class RealSymlinkResolutionTests(unittest.TestCase):
    def test_real_filesystem_existing_missing_relative_multihop_loop_and_sibling(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as temporary:
            base = Path(temporary)
            demo = base / "demo"
            reserved = base / "reserved"
            demo_child = demo / "other"
            reserved_child = reserved / "other"
            demo_child.mkdir(parents=True)
            reserved_child.mkdir(parents=True)
            alias = base / "alias"
            alias.symlink_to(demo_child, target_is_directory=True)
            backend = remote.RealBackend()
            self.assertIsNotNone(remote.home_conflict_reason(backend, str(demo), str(alias)))
            self.assertIsNotNone(remote.home_conflict_reason(
                backend, str(demo), str(alias / "missing")))
            link2 = base / "link2"
            link2.symlink_to(Path("demo") / "other", target_is_directory=True)
            link1 = base / "link1"
            link1.symlink_to(Path("link2"), target_is_directory=True)
            self.assertIsNotNone(remote.home_conflict_reason(backend, str(demo), str(link1)))
            self.assertIsNotNone(remote.home_conflict_reason(
                backend, str(demo), str(link1 / "missing")))
            chain = backend.path_chain(str(link1 / "missing"))
            resolved_ids = {(entry["dev"], entry["ino"])
                            for entry in chain["resolved_entries"]}
            self.assertIn((demo.stat().st_dev, demo.stat().st_ino), resolved_ids)
            independent = base / "independent"
            independent.symlink_to(reserved_child, target_is_directory=True)
            self.assertIsNone(remote.home_conflict_reason(backend, str(demo), str(independent)))
            loop_a, loop_b = base / "loop-a", base / "loop-b"
            loop_a.symlink_to(Path("loop-b"))
            loop_b.symlink_to(Path("loop-a"))
            with self.assertRaises(ValueError):
                backend.path_chain(str(loop_a))


if __name__ == "__main__":
    unittest.main()

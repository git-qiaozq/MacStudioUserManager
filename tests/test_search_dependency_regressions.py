"""搜索权限依赖链回归；真实 chmod 仅用于项目内自建临时目录。"""
import contextlib
import io
import os
import stat
import tempfile
import unittest
from pathlib import Path

from studio_manager import remote
from tests.fake_backend import FakeBackend

ROOT = Path(__file__).resolve().parent.parent


def add_virtual_directory(backend, path, model_from="reserved"):
    info = dict(backend.homes[model_from])
    info["path"] = path
    info["ino"] += 200
    backend.homes["virtual:" + path] = info


class ConditionalSymlinkAccountTests(unittest.TestCase):
    def dangerous_backend(self, missing):
        backend = FakeBackend()
        add_virtual_directory(backend, "/Users/reserved/own")
        backend.home_symlinks.update({
            "/Users/alias": "/Users/demo/other",
            "/Users/demo/other": "/Users/reserved/own",
        })
        backend.users["reserved"]["NFSHomeDirectory"] = [
            "/Users/alias/missing" if missing else "/Users/alias"]
        return backend

    def test_two_alias_examples_are_rejected_in_preview(self):
        for missing in (False, True):
            with self.subTest(missing=missing, phase="preview"):
                backend = self.dangerous_backend(missing)
                plan = remote.build_delete_plan(backend, "demo")
                self.assertFalse(plan["eligible"], plan["blockers"])
                self.assertTrue(any("家目录与其他账户共用或嵌套：reserved" in blocker
                                    for blocker in plan["blockers"]))

    def test_two_alias_examples_are_rejected_at_first_locked_write(self):
        for missing in (False, True):
            with self.subTest(missing=missing, phase="first-write"):
                backend = FakeBackend()
                expected = remote.build_delete_plan(backend, "demo")["snapshot"]
                add_virtual_directory(backend, "/Users/reserved/own")
                backend.home_symlinks.update({
                    "/Users/alias": "/Users/demo/other",
                    "/Users/demo/other": "/Users/reserved/own",
                })
                backend.users["reserved"]["NFSHomeDirectory"] = [
                    "/Users/alias/missing" if missing else "/Users/alias"]
                with self.assertRaises(ValueError), contextlib.redirect_stderr(io.StringIO()):
                    remote.execute_delete(backend, expected)
                self.assertEqual(backend.operations, ["lock"])
                self.assertIn("demo", backend.users)
                self.assertEqual(backend.homes["demo"]["uid"], 7103)

    def test_two_alias_examples_are_rejected_by_recovery(self):
        for missing in (False, True):
            with self.subTest(missing=missing, phase="recovery"):
                backend = self.dangerous_backend(missing)
                expected = remote.build_delete_plan(FakeBackend(), "demo")["snapshot"]
                del backend.users["demo"]
                state = {"removed_groups": [], "key_removed": True, "delete_attempted": True,
                         "account_deleted": False, "home_sealed": False}
                errors = io.StringIO()
                with contextlib.redirect_stderr(errors):
                    remote.recover_delete(backend, expected, state)
                self.assertFalse(state["home_sealed"])
                self.assertNotIn("seal", backend.operations)
                self.assertEqual(backend.homes["demo"]["uid"], 7103)
                self.assertNotIn("完整封存状态", errors.getvalue())

    def test_relative_multihop_and_dotdot_dependencies_are_retained(self):
        backend = FakeBackend()
        add_virtual_directory(backend, "/Users/reserved/own")
        backend.home_symlinks.update({
            "/Users/alias": "../Users/demo/other",
            "/Users/demo/other": "../reserved/own",
        })
        backend.users["reserved"]["NFSHomeDirectory"] = ["/Users/alias/missing"]
        self.assertFalse(remote.build_delete_plan(backend, "demo")["eligible"])
        backend.users["reserved"]["NFSHomeDirectory"] = ["/Users/demo/../reserved/own"]
        self.assertFalse(remote.build_delete_plan(backend, "demo")["eligible"])
        backend.users["reserved"]["NFSHomeDirectory"] = ["/Users/reserved/../reserved/own"]
        self.assertTrue(remote.build_delete_plan(backend, "demo")["eligible"])

    def test_independent_link_chain_and_normal_success_are_preserved(self):
        backend = FakeBackend()
        add_virtual_directory(backend, "/Users/reserved/own")
        backend.home_symlinks["/Users/alias"] = "/Users/reserved/own"
        backend.users["reserved"]["NFSHomeDirectory"] = ["/Users/alias"]
        plan = remote.build_delete_plan(backend, "demo")
        self.assertTrue(plan["eligible"], plan["blockers"])
        with contextlib.redirect_stdout(io.StringIO()):
            remote.execute_delete(backend, plan["snapshot"])
        self.assertNotIn("demo", backend.users)
        self.assertEqual(backend.homes["demo"]["mode"], 0o700)


class RealSearchDependencyTests(unittest.TestCase):
    def make_chain(self, base):
        demo = base / "demo"
        own = base / "reserved" / "own"
        own.mkdir(parents=True)
        demo.mkdir()
        (demo / "other").symlink_to(Path("..") / "reserved" / "own", target_is_directory=True)
        alias = base / "alias"
        alias.symlink_to(demo / "other", target_is_directory=True)
        return demo, own, alias

    def test_real_intermediate_absolute_reset_relative_dotdot_and_independent_paths(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as temporary:
            base = Path(temporary)
            demo, own, alias = self.make_chain(base)
            backend = remote.RealBackend()
            for path in (alias, alias / "missing"):
                with self.subTest(path=path):
                    self.assertIsNotNone(remote.home_conflict_reason(
                        backend, str(demo), str(path)))
                    chain = backend.path_chain(str(path))
                    identities = {(entry["dev"], entry["ino"])
                                  for entry in chain["resolved_entries"]}
                    self.assertIn((demo.stat().st_dev, demo.stat().st_ino), identities)
                    self.assertIn((own.stat().st_dev, own.stat().st_ino), identities)
            self.assertIsNotNone(remote.home_conflict_reason(
                backend, str(demo), str(demo / ".." / "reserved" / "own")))
            self.assertIsNone(remote.home_conflict_reason(
                backend, str(demo), str(base / "reserved" / ".." / "reserved" / "own")))
            absolute_alias = demo / "absolute-alias"
            absolute_alias.symlink_to(own, target_is_directory=True)
            self.assertIsNotNone(remote.home_conflict_reason(
                backend, str(demo), str(absolute_alias / "missing")))
            self.assertIsNone(remote.home_conflict_reason(backend, str(demo), str(own)))

    def test_only_temporary_directory_search_permission_removal_causes_eacces_and_recovers(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as temporary:
            base = Path(temporary)
            demo, own, alias = self.make_chain(base)
            backend = remote.RealBackend()
            original_mode = stat.S_IMODE(demo.stat().st_mode)
            self.assertEqual(os.stat(alias).st_ino, own.stat().st_ino)
            try:
                os.chmod(demo, 0o600)
                with self.assertRaises(PermissionError):
                    os.stat(alias)
                with self.assertRaises(ValueError):
                    backend.path_chain(str(alias / "missing"))
            finally:
                os.chmod(demo, original_mode)
            self.assertEqual(os.stat(alias).st_ino, own.stat().st_ino)
            self.assertIsNotNone(remote.home_conflict_reason(
                backend, str(demo), str(alias / "missing")))


if __name__ == "__main__":
    unittest.main()

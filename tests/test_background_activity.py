"""Offline regressions for system services and implicit local group membership."""
import contextlib
import io
import os
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from studio_manager import remote
from tests.fake_backend import FakeBackend, group, user_record

LOCAL_GUID = "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000003D"


def services(count=8):
    return dict(login_sessions=0, processes=count, system_processes=count, console=False)


class ProcessIdentityTests(unittest.TestCase):
    def activity(self, ps):
        def run(*args):
            if args[0] == "/usr/bin/who":
                return b""
            if args[0] == "/bin/ps":
                self.assertEqual(args[2], "uid=,ruid=,pid=,ppid=,pgid=,tty=")
                return ps.encode()
            if args[0] == "/usr/bin/stat":
                return b"root\n"
            raise AssertionError(args)

        backend = remote.RealBackend()
        backend.run = run
        return backend.activity("demo", 7103)

    def test_only_known_executables_on_read_only_system_volume(self):
        with patch.object(remote, "executable_path") as path, \
             patch.object(remote.os, "lstat") as ls, patch.object(remote.os, "statvfs") as fs:
            ls.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0)
            fs.return_value = SimpleNamespace(f_flag=os.ST_RDONLY)
            for name in remote.SYSTEM_SERVICES:
                path.return_value = name
                self.assertTrue(remote.verified_service(32))
            for name in [None, "trustd", "/tmp/trustd", "/usr/bin/ssh", "/bin/zsh", "/usr/libexec/other"]:
                path.return_value = name
                self.assertFalse(remote.verified_service(32))
            path.return_value = "/usr/libexec/trustd"
            fs.return_value = SimpleNamespace(f_flag=0)
            self.assertFalse(remote.verified_service(32))
            fs.return_value = SimpleNamespace(f_flag=os.ST_RDONLY)
            for mode, owner in [(stat.S_IFREG | 0o775, 0), (stat.S_IFREG | 0o755, 7103),
                                (stat.S_IFLNK | 0o755, 0)]:
                ls.return_value = SimpleNamespace(st_mode=mode, st_uid=owner)
                self.assertFalse(remote.verified_service(32))
            path.side_effect = PermissionError
            self.assertTrue(remote.active_use(self.activity("7103 7103 32 1 32 ??")))

    def test_parent_terminal_group_and_both_uids_required(self):
        ps = """7103 7103 10 1 10 ??
7103 7103 11 1 11 ttys001
7103 7103 12 3 12 ??
7103 7103 13 1 15 ??
7103 0 14 1 14 ??
0 7103 15 1 15 ??
7104 7104 16 1 16 ??
7103 7103 17 1 17 ??
"""
        with patch.object(remote, "verified_service", side_effect=lambda pid: pid != 17) as verify:
            result = self.activity(ps)
            self.assertEqual([c.args[0] for c in verify.call_args_list], [10, 17])
        self.assertEqual(result["processes"], 7)
        self.assertEqual(result["system_processes"], 1)
        self.assertEqual(remote.blocking_processes(result), 6)

    def test_inconsistent_counts_never_allow_deletion(self):
        for count in [-1, 9, True]:
            with self.assertRaises(ValueError):
                remote.active_use({**services(), "system_processes": count})


class DeletionTests(unittest.TestCase):
    def setUp(self):
        self.b = FakeBackend()
        self.b.activity_data["demo"] = services()

    def test_full_mock_delete_with_background_services_and_inherited_permissions(self):
        b = self.b
        b.groups.append(group("localaccounts", 61, LOCAL_GUID))
        lp = group("_lpoperator", 100, "GUID-LP")
        lp["NestedGroups"] = [LOCAL_GUID]
        b.groups.append(lp)
        base = b.effective_gids
        b.effective_gids = lambda user: base(user) | {61, 100}
        plan = remote.build_delete_plan(b, "demo")
        self.assertTrue(plan["eligible"], plan["blockers"])
        self.assertIn("localaccounts", plan["snapshot"]["implicit_groups"])
        self.assertIn("_lpoperator", plan["snapshot"]["effective_groups"])
        with contextlib.redirect_stdout(io.StringIO()):
            remote.execute_delete(b, plan["snapshot"])
        self.assertNotIn("group:localaccounts", b.operations)
        self.assertNotIn("group:_lpoperator", b.operations)
        self.assertIn("account", b.operations)
        self.assertIn("seal", b.operations)
        request = {**{k: plan[k] for k in ("user", "uid", "guid", "home_digest")}, "operation": "delete"}
        self.assertEqual(remote.verify_result(b, request)["state"], "absent")

    def test_unknown_or_unverified_privileges_still_block(self):
        b = self.b
        b.groups.append(group("localaccounts", 61, LOCAL_GUID))
        b.effective_overrides["demo"] = b.effective_gids("demo") | {61, 999}
        self.assertFalse(remote.build_delete_plan(b, "demo")["eligible"])
        b.effective_overrides["demo"].remove(999)
        b.member_overrides["demo", "localaccounts"] = False
        self.assertFalse(remote.build_delete_plan(b, "demo")["eligible"])
        b.member_overrides.clear()
        b.groups[-1]["GeneratedUID"] = ["DIFFERENT"]
        self.assertFalse(remote.build_delete_plan(b, "demo")["eligible"])

    def test_active_sessions_console_and_other_processes_still_block(self):
        for change in [dict(login_sessions=1), dict(console=True), dict(processes=9)]:
            self.b.activity_data["demo"] = {**services(), **change}
            plan = remote.build_delete_plan(self.b, "demo")
            self.assertFalse(plan["eligible"])
            if "processes" in change:
                self.assertIn("1 个用户进程", plan["blockers"][0])

    def test_new_user_process_between_steps_stops_before_account_delete(self):
        snapshot = remote.build_delete_plan(self.b, "demo")["snapshot"]
        def start_process(backend, changed):
            backend.activity_data["demo"]["processes"] += 1
        self.b.after_group_change = start_process
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaisesRegex(ValueError, "写前发现活跃"):
            remote.execute_delete(self.b, snapshot)
        self.assertNotIn("account", self.b.operations)
        self.assertIn("demo", self.b.keys)

    def test_residue_cleanup_rechecks_services_and_uid(self):
        b = self.b
        b.users["sample"] = user_record("sample", 7105, "GUID-NEW")
        b.activity_data["sample"] = services()
        token = remote.failed_identity("sample", 7105, "GUID-NEW")
        plan = remote.build_delete_plan(b, "sample", token)
        self.assertTrue(plan["eligible"])
        with contextlib.redirect_stdout(io.StringIO()):
            remote.execute_cleanup(b, plan["snapshot"])
        self.assertNotIn("sample", b.users)

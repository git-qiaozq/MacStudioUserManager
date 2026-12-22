"""Incomplete registrations: no real dscl, SSH, sudo or HOME creation."""
import base64
import contextlib
import io
import shlex
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from macOS import app_bridge
from studio_manager import remote
from tests.fake_backend import FakeBackend, group, home, key, user_record


class ResidueTests(unittest.TestCase):
    def setUp(self):
        self.b = FakeBackend()
        self.b.users["sample"] = user_record("sample", 7105, "GUID-NEW")
        self.token = remote.failed_identity("sample", 7105, "GUID-NEW")

    def preview(self):
        return remote.build_delete_plan(self.b, "sample", self.token)

    def test_missing_home_shows_details_but_normal_delete_blocked(self):
        detail = remote.user_detail(self.b, "sample")["user"]
        self.assertTrue(detail["home_missing"])
        self.assertIsNone(detail["home_info"])
        self.assertFalse(remote.build_delete_plan(self.b, "sample")["eligible"])
        self.assertFalse(remote.build_delete_plan(self.b, "sample", "wrong")["eligible"])
        self.assertEqual(self.b.operations, [])

    def test_cleanup_only_deletes_verified_record(self):
        plan = self.preview()
        self.assertTrue(plan["cleanup"] and plan["eligible"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            remote.execute_cleanup(self.b, plan["snapshot"])
        self.assertIn("已清理未完成开户记录 sample", out.getvalue())
        self.assertEqual(self.b.operations, ["lock", "account"])
        self.assertNotIn("sample", self.b.users)
        self.assertEqual(set(self.b.homes), {"reserved", "demo", "labadmin"})

    def test_mac_localaccounts_implicit_group_has_to_match(self):
        self.b.groups.append(group("localaccounts", 61, "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000003D"))
        self.b.effective_overrides["sample"] = {20, 61}
        self.assertTrue(self.preview()["eligible"])
        self.b.member_overrides["sample", "localaccounts"] = False
        self.assertFalse(self.preview()["eligible"])

    def test_ordinary_account_and_protected_users_never_eligible(self):
        for name in ("reserved", "labadmin", "demo"):
            del self.b.homes[name]
            record = self.b.users[name]
            token = remote.failed_identity(name, int(record["UniqueID"][0]), record["GeneratedUID"][0])
            self.assertFalse(remote.build_delete_plan(self.b, name, token)["eligible"])
        self.b.users["sample"]["UniqueID"] = ["400"]
        self.assertFalse(remote.build_delete_plan(self.b, "sample",
                         remote.failed_identity("sample", 400, "GUID-NEW"))["eligible"])

    def test_stale_identity_and_new_activity_never_write(self):
        snapshot = self.preview()["snapshot"]
        for change in (
            lambda b: b.homes.update(sample=home("sample", 7105)),
            lambda b: b.users["sample"].update(GeneratedUID=["NEW-GUID"]),
            lambda b: b.users.update(other=user_record("other", 7105, "OTHER")),
            lambda b: b.users.update(other=user_record("other", 7106, "GUID-NEW")),
            lambda b: b.users.update(other=user_record("other", 7106, "OTHER", "/Users/sample/child")),
            lambda b: b.users["sample"].update(RecordName=["sample", "alias"]),
            lambda b: b.users["sample"].update(NFSHomeDirectory=["/Users/elsewhere"]),
            lambda b: b.home_symlinks.update({"/Users/sample": "/Users/demo"}),
            lambda b: b.keys.update(sample=key("sample")),
            lambda b: b.activity_data.update(sample=dict(processes=1, login_sessions=0, console=False)),
            lambda b: b.groups[3]["GroupMembership"].append("sample"),
            lambda b: b.groups[0]["GroupMembers"].append("GUID-NEW"),
            lambda b: b.groups[2]["GroupMembership"].append("sample"),
            lambda b: b.effective_overrides.update(sample={20, 999}),
            lambda b: b.member_overrides.update({("sample", remote.ACCESS): True}),
        ):
            with self.subTest(change=change.__code__.co_firstlineno):
                self.setUp()
                change(self.b)
                with self.assertRaises(ValueError):
                    remote.execute_cleanup(self.b, snapshot)
                self.assertNotIn("account", self.b.operations)
                self.assertNotIn("seal", self.b.operations)

    def test_late_home_and_failure_after_delete(self):
        snapshot = self.preview()["snapshot"]
        with patch.object(self.b, "missing_home_parent", side_effect=[[1, 100], None]):
            with self.assertRaises(ValueError):
                remote.execute_cleanup(self.b, snapshot)
        self.assertIn("sample", self.b.users)
        self.b.fail_at, self.b.fail_after_write = "account", True
        with self.assertRaises(ValueError):
            remote.execute_cleanup(self.b, snapshot)
        self.assertNotIn("seal", self.b.operations)

    def test_cleanup_apply_requires_reviewed_snapshot(self):
        with contextlib.ExitStack() as stack:
            for stream in (remote.sys.stdin, remote.sys.stdout, remote.sys.stderr):
                stack.enter_context(patch.object(stream, "isatty", return_value=True))
            confirm = stack.enter_context(patch.object(remote, "confirmation"))
            for data in ({}, {"preview_digest": "0" * 64}):
                with self.assertRaises(ValueError):
                    remote.delete_apply(self.b, dict(user="sample", failed_token=self.token, **data))
            confirm.assert_not_called()


class CreateHomeTests(unittest.TestCase):
    def setUp(self):
        argv = app_bridge.create_command("sample", "Test", b"unused", "unused", True)
        source = zlib.decompress(base64.b64decode(shlex.split(argv[-1])[-3]))
        self.ns = {"__name__": "studio"}
        exec(source, self.ns)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.users = Path(tmp.name)
        self.ident = ("7105", "20", "GUID-NEW", str(self.users / "sample"), "/bin/zsh")
        self.parent = self.ns["file_id"](self.users.lstat())
        self.create = Mock(side_effect=lambda *args: (self.users / "sample").mkdir())
        self.verify = Mock(return_value=(1, 2))
        self.ns.update(USERS=self.users, trusted=Mock(), identity=Mock(return_value=self.ident),
                       pwd=SimpleNamespace(getpwnam=lambda u: SimpleNamespace(pw_uid=7105),
                                           getpwuid=lambda i: SimpleNamespace(pw_name="sample")),
                       run=self.create, _verify_home=self.verify)

    def check(self, **kwargs):
        return self.ns["check_home"]("sample", self.ident, self.parent, **kwargs)

    def test_create_for_fresh_account_only(self):
        self.assertEqual(self.check(started=1), (1, 2))
        self.create.assert_called_once_with("/usr/sbin/createhomedir", "-c", "-l", "-u", "sample")
        self.verify.assert_called_once_with("sample", self.ident, self.parent, original=None, started=1)
        self.check(started=1)
        self.assertEqual(self.create.call_count, 1)

    def test_never_recreate_during_later_check_or_after_identity_change(self):
        self.check(original=(1, 2))
        self.ns["identity"].return_value = ("other",)
        with self.assertRaises(ValueError):
            self.check(started=1)
        self.create.assert_not_called()

    def test_missing_after_command_fails_and_produces_identity_only(self):
        self.create.side_effect = None
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(ValueError):
            self.check(started=1)
        self.verify.assert_not_called()
        self.assertEqual(out.getvalue().strip(), "HOME_CREATE_FAILED " +
                         remote.failed_identity("sample", 7105, "GUID-NEW"))

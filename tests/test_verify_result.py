"""Independent post-operation verification never calls a write method."""
import contextlib
import io
import unittest
from unittest.mock import patch

from macOS import app_bridge
from studio_manager import remote
from tests.fake_backend import FakeBackend, home, key, user_record


class ResultTests(unittest.TestCase):
    def setUp(self):
        self.b = FakeBackend()
        self.request = dict(user="sample", operation="cleanup", uid=7105, guid="GUID-NEW",
                            home_digest=remote.snapshot_digest([1, 100]))

    def state(self, **kwargs):
        operations = list(self.b.operations)
        result = remote.verify_result(self.b, {**self.request, **kwargs})
        self.assertEqual(self.b.operations, operations)
        self.assertEqual(result["action"], "verify")
        return result["state"]

    def test_cleanup_complete_or_incomplete(self):
        self.assertEqual(self.state(), "absent")
        with patch.object(self.b, "uid_cached", return_value=True):
            self.assertEqual(self.state(), "uidInUse")
        self.b.activity_data["sample"] = {"processes": 1}
        self.assertEqual(self.state(), "uidInUse")
        self.b.activity_data.clear()
        self.assertEqual(self.state(home_digest="incorrect"), "homeChanged")
        self.b.homes["sample"] = home("sample", 7105)
        self.assertEqual(self.state(), "homeChanged")
        self.b.homes.pop("sample")
        self.b.keys["sample"] = key("sample", 7105)
        self.assertEqual(self.state(), "accessRemains")
        self.b.keys.clear()
        self.b.groups[1]["GroupMembers"].append("GUID-NEW")
        self.assertEqual(self.state(), "accessRemains")

    def test_identity_not_confused_with_replacement(self):
        self.b.users["sample"] = user_record("sample", 7105, "GUID-NEW")
        self.assertEqual(self.state(), "stillPresent")
        self.b.users["sample"]["GeneratedUID"] = ["DIFFERENT"]
        self.assertEqual(self.state(), "identityChanged")
        del self.b.users["sample"]
        self.assertEqual(self.state(uid=7103), "identityChanged")
        self.assertEqual(self.state(guid="GUID-DEMO"), "identityChanged")

    def test_normal_delete_requires_original_sealed_directory(self):
        plan = remote.build_delete_plan(self.b, "demo")
        self.request.update(operation="delete", user="demo", uid=plan["uid"], guid=plan["guid"],
                            home_digest=plan["home_digest"])
        with contextlib.redirect_stdout(io.StringIO()):
            remote.execute_delete(self.b, plan["snapshot"])
        self.assertEqual(self.state(), "absent")
        self.b.homes["demo"]["ino"] += 1
        self.assertEqual(self.state(), "sealUnknown")
        self.b.homes["demo"]["ino"] -= 1
        self.b.homes["demo"]["mode"] = 0o755
        self.assertEqual(self.state(), "sealUnknown")

    def test_recovery_after_stale_lookup_requires_a_separate_full_check(self):
        plan = remote.build_delete_plan(self.b, "demo")
        self.request.update(operation="delete", user="demo", uid=plan["uid"], guid=plan["guid"],
                            home_digest=plan["home_digest"])
        stale = remote.DirectoryCacheMismatch("cached")
        report = io.StringIO()
        with patch.object(self.b, "account_exists", side_effect=stale), \
                contextlib.redirect_stderr(report), self.assertRaises(remote.DirectoryCacheMismatch):
            remote.execute_delete(self.b, plan["snapshot"])
        self.assertIn("目录账户记录：已不存在", report.getvalue())
        self.assertIn("已持锁确认完整封存状态", report.getvalue())
        with patch.object(self.b, "account_exists", side_effect=[stale, False]), \
                patch.object(remote.time, "sleep") as sleep:
            self.assertEqual(self.state(), "absent")
            sleep.assert_called_once_with(0.25)
        self.assertEqual(self.b.operations.count("account"), 1)
        self.assertEqual(self.b.operations.count("seal"), 1)
        self.b.homes["demo"]["uid"] = 7103
        self.assertEqual(self.state(), "sealUnknown")

    def test_cache_wait_is_bounded_and_does_not_swallow_errors(self):
        stale = remote.DirectoryCacheMismatch("cached")
        with patch.object(self.b, "account_exists", side_effect=stale) as lookup, \
                patch.object(remote.time, "sleep") as sleep:
            self.assertEqual(self.state(), "cachePending")
            self.assertEqual(lookup.call_count, 3)
            self.assertEqual(sleep.call_count, 2)
        with patch.object(self.b, "account_exists", side_effect=ValueError("other")) as lookup:
            with self.assertRaisesRegex(ValueError, "other"):
                self.state()
            lookup.assert_called_once()

    def test_create_readback_cannot_prove_privileged_checks(self):
        self.request.update(operation="create", name="演示成员", fingerprint="SHA256:FAKE-demo")
        self.assertEqual(self.state(), "noRecord")
        self.assertEqual(self.state(user="demo"), "present")
        self.assertEqual(self.state(user="demo", fingerprint="other"), "keyMismatch")
        del self.b.homes["demo"]
        self.assertEqual(self.state(user="demo"), "homeMissing")

    def test_verify_only_sends_allowlisted_data(self):
        with patch.object(app_bridge.transport, "read", return_value={}) as read:
            app_bridge.prepare(dict(action="verify", demo=False, operation="cleanup", user="sample",
                                    uid=7105, guid="GUID-NEW", homeDigest=self.request["home_digest"],
                                    key="unused", snapshot="unused"))
            read.assert_called_once_with(dict(action="verify", **self.request))
            for change in [dict(demo=True), dict(operation="apply")]:
                with self.assertRaises(ValueError):
                    app_bridge.prepare({**self.request, "action": "verify", "demo": False, **change})
            read.assert_called_once()

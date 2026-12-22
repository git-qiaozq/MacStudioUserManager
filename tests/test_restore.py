"""Run the bundled restore source with temporary homes, no root or live writes."""
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import shlex
import tempfile
import unittest
from unittest.mock import Mock, patch
import zlib

from macOS import app_bridge


class RestoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.command = app_bridge.restore_command("sample", "Test", b"unused", "fp", {})
        cls.program = zlib.decompress(base64.b64decode(shlex.split(cls.command[-1])[-3]))

    def setUp(self):
        self.ns = {"__name__": "studio"}
        exec(self.program, self.ns)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.old = self.root / "sample"
        self.old.mkdir(mode=0o700)
        self.uid = os.getuid()
        self.gid = os.getgid()
        inventory = self.ns["inventory"]
        self.scan = lambda p: inventory(p, self.uid, owner=self.uid)

    def test_filters_and_private_copy(self):
        (self.old / "Documents").mkdir()
        (self.old / "Documents"/"项目.md").write_text("工作数据")
        (self.old / ".ssh").mkdir()
        (self.old / ".ssh"/"config").write_text("ignored")
        (self.old / "Library").mkdir()
        (self.old / "Library"/"cookie").write_text("ignored")
        (self.old / "token.pem").write_text("ignored")
        (self.old / "secret.txt").write_text("-----BEGIN OPENSSH " + "PRIVATE KEY" + "-" * 5)
        (self.old / "alias").symlink_to("Documents")
        (self.old / "outside").symlink_to(self.root)
        (self.old / "hard").write_text("ignored")
        os.link(self.old / "hard", self.root / "second")
        stats, files = self.scan(self.old)
        self.assertEqual((stats["count"], stats["skipped"]), (2, 6))
        stage = self.root / "stage"
        self.assertEqual(self.ns["stage_files"](self.old, stage, files, self.uid, self.gid), 1)
        copied = stage/"Documents"/"项目.md"
        self.assertEqual(copied.read_text(), "工作数据")
        self.assertEqual(copied.stat().st_mode & 0o777, 0o600)
        self.assertEqual(set(stage.iterdir()), {stage/"Documents"})
        self.assertEqual((self.old / ".ssh"/"config").read_text(), "ignored")
        self.assertEqual((self.root / "second").read_text(), "ignored")

    def test_new_uid_access_probe_drops_rights_and_fails_closed(self):
        self.ns["subprocess"] = Mock(DEVNULL=-3)
        run = self.ns["subprocess"].run
        run.return_value.returncode = 1
        with self.assertRaises(ValueError):
            self.ns["verify_access"](self.old, 55001, 1)
        argv, options = run.call_args
        self.assertEqual(options["user"], 55001)
        self.assertEqual(options["group"], 20)
        self.assertEqual(options["extra_groups"], [])
        self.assertEqual(argv[0][:5], ["/usr/bin/python3", "-I", "-B", "-S", "-c"])
        compile(argv[0][5], "<probe>", "exec")

    def test_mac_clone_and_non_overwriting_move(self):
        (self.old/"file").write_text("test")
        (self.old/"shortcut").symlink_to("/dev/null")
        clone = self.root / "Backup"
        self.ns["native_call"]("clonefile", self.old, clone, 5)
        self.assertEqual(self.scan(self.old)[0]["layout"], self.scan(clone)[0]["layout"])
        with self.assertRaises(OSError):
            self.ns["move_exclusive"](self.old, clone)
        self.ns["move_exclusive"](self.old, self.root / "Original")
        self.assertEqual((clone/"file").read_text(), "test")
        self.assertTrue((clone/"shortcut").is_symlink())

    def test_metadata_change_stops_and_nonregular_input_fails(self):
        path = self.old / "work"
        path.write_text("a")
        meta, files = self.scan(self.old)
        path.write_text("new")
        self.assertNotEqual(meta, self.scan(self.old)[0])
        with self.assertRaises(ValueError):
            self.ns["stage_files"](self.old, self.root / "stage", files, self.uid, self.gid)
        os.mkfifo(self.old / "pipe")
        with self.assertRaises(ValueError):
            self.scan(self.old)

    def test_uid_selection(self):
        self.ns["pwd"] = Mock()
        self.ns["pwd"].getpwuid.side_effect = [object(), KeyError()]
        self.assertEqual(self.ns["allocate_uid"]({7101, 7102, 7107}, 7105, b"7108 7109\n0 0\n"), 7111)
        with self.assertRaises(ValueError):
            self.ns["allocate_uid"]({7101}, 7105, b"broken")
        with self.assertRaises(ValueError):
            self.ns["allocate_uid"]({60000}, 7105, b"0 0\n")

    def test_restoration_cannot_use_simulation_or_swapped_identity(self):
        receipt = dict(user="sample", name="Test", host=app_bridge.HOST)
        req = dict(action="restore", demo=True, user="sample", name="Test", receipt=receipt)
        with self.assertRaises(ValueError):
            app_bridge.prepare(req)
        with self.assertRaisesRegex(ValueError, "封存记录"):
            app_bridge.prepare(dict(req, demo=False, user="other"))
        self.assertIn("-T", self.command)
        self.assertEqual(shlex.split(self.command[-1])[-1], "preview")

    def run_restore(self, fail_at=None):
        b = Mock()
        b.account_exists.return_value = False
        b.uid_cached.return_value = False
        b.activity.return_value = dict(login_sessions=0, processes=0, console=False)
        dest = self.root / "archive" / "sample-old"
        plan = dict(backup=str(dest), oldUID=self.uid, newUID=59001, token="xyz")
        (self.old / "work").write_text("hello")
        inode = self.old.stat().st_ino
        def meta(user, path=None):
            p = Path(path or self.old)
            return dict(path=str(p), dev=p.stat().st_dev, ino=p.stat().st_ino, acl=[], uid=0, gid=0, mode=0o700)
        b.home_info.side_effect = meta
        digest = self.ns["audit"]["home_digest"](meta("sample"))
        request = dict(user="sample", name="Test", fingerprint="fp", receipt=dict(guid="OLD",homeDigest=digest))
        ident = ("59001","20","NEW",str(self.old),"/bin/zsh")
        inv, stage = self.ns["inventory"], self.ns["stage_files"]
        def add(argv, **kwargs):
            self.assertEqual(argv[argv.index("-UID")+1], "59001")
            self.assertTrue((dest/"Original"/"work").exists())
            self.assertTrue((dest/"Backup"/"work").exists())
            if fail_at == "account":
                return 1
            self.old.mkdir(mode=0o700)
            return 0
        def fake_edit(user, group, flag):
            self.assertEqual((self.old/"Recovered Documents"/"work").read_text(), "hello")
            if fail_at == "group":
                raise ValueError("mock")
        self.ns.update(USERS=self.root, ARCHIVES=dest.parent, KEYS=self.root/"keys",
                       trusted=Mock(), inventory=lambda p, uid: inv(p,uid,self.uid),
                       stage_files=lambda src,dst,entries,uid,gid: stage(src,dst,entries,self.uid,self.gid),
                       preflight=Mock(return_value=(set(),set(),{})), identity=Mock(return_value=ident),
                       check_home=lambda *a, **kw: self.ns["file_id"](self.old.stat()),
                       policy=Mock(), verify_access=Mock(), verify_groups=Mock(), install=Mock(), verify_key=Mock(),
                       recover=Mock(), edit=Mock(side_effect=fake_edit), progress=Mock(),
                       subprocess=Mock(call=add))
        self.ns["audit"]["deleted_identity_matches"] = Mock()
        with patch("signal.signal"):
            if fail_at:
                with self.assertRaises(ValueError):
                    self.ns["restore_account"](b,request,plan,b"line",self.scan(self.old)[0])
            else:
                self.ns["restore_account"](b,request,plan,b"line",self.scan(self.old)[0])
        if fail_at == "account":
            self.assertEqual(self.old.stat().st_ino, inode)
            self.ns["edit"].assert_not_called()
        else:
            self.assertEqual((dest/"Original").stat().st_ino, inode)
            self.assertEqual((dest/"Original"/"work").read_text(), "hello")
            if fail_at == "group":
                self.ns["recover"].assert_called_once()
            else:
                self.ns["progress"].assert_called_with("OK sample xyz 1")
        self.assertEqual((dest/"Backup"/"work").read_text(), "hello")

    def test_mock_success_grants_access_after_migration(self):
        self.run_restore()

    def test_failed_account_preserves_backup_and_restores_original_path(self):
        self.run_restore("account")

    def test_failed_group_compensates_and_preserves_original(self):
        self.run_restore("group")

    def test_cancel_before_confirmation_never_starts_mutations(self):
        fake = Mock(environ={})
        fake.getuid.return_value = fake.geteuid.return_value = 0
        backend = Mock()
        backend.validate_sudo_identity.return_value = self.ns["ADMIN"]
        self.ns["audit"]["RealBackend"] = Mock(return_value=backend)
        payload = dict(user="sample",name="Test",line="public",fingerprint="fp",
                       token="xyz",connection="unused")
        self.ns.update(sys=Mock(argv=["p","code",app_bridge.transport.encoded_request(payload),"root"]),
                       os=fake, validate=Mock(return_value=(b"test","fp")),
                       connection=Mock(), inspect_restore=Mock(return_value=dict(token="xyz",oldUID=7105)),
                       run=Mock(), inventory=Mock(return_value=(dict(size=0,total=0,count=0,skipped=0),[])),
                       check_free=Mock(), private_terminal=lambda:contextlib.nullcontext(0),
                       answer=Mock(return_value=b"RESTORE another"), restore_account=Mock())
        with patch("signal.signal"), contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError,"取消"):
            self.ns["restore_entry"]()
        backend.lock.assert_not_called()
        self.ns["restore_account"].assert_not_called()

"""GUI bridge tests use local public test data, mocks and an in-memory directory."""
import base64
import contextlib
import json
import shlex
import unittest
from tests.public_sample import public_sample
from unittest.mock import patch, Mock

from macOS import app_bridge as bridge
from studio_manager import remote, transport
from tests.fake_backend import FakeBackend


class AppBridgeTests(unittest.TestCase):
    def setUp(self):
        key = public_sample() + "\n"
        self.request = dict(action="preview", user="sample", name="示例", key=key, demo=True)
        self.fp = bridge.prepare(self.request)["fingerprint"]

    def test_demo_does_not_connect(self):
        with patch.object(bridge, "ssh_command") as ssh:
            result = bridge.prepare(self.request)
            self.assertNotIn("key", result)
            self.assertEqual(result["fingerprint"], self.fp)
            for action in ["create", "delete", "unknown"]:
                with self.assertRaises(ValueError):
                    bridge.prepare(dict(self.request, action=action, fingerprint=self.fp, snapshot="1"*64))
            ssh.assert_not_called()

    def test_invalid_input_never_reaches_ssh(self):
        for changes in [dict(key="invalid private material"), dict(user="a;id"),
                        dict(key=self.request["key"]*2), dict(name="name\nCREATE sample"),
                        dict(action="create", fingerprint="other"), dict(action="delete", snapshot=""),
                        dict(demo=0)]:
            with self.subTest(changes=changes), patch.object(bridge, "ssh_command") as ssh:
                with self.assertRaises(ValueError):
                    bridge.prepare({**self.request, "demo": False, **changes})
                ssh.assert_not_called()

    def test_preview_command_and_returned_identity(self):
        request = dict(self.request, demo=False)
        with patch.object(bridge, "preview", wraps=bridge.preview), patch.object(bridge, "create_command",
                wraps=bridge.create_command) as make:
            line = self.request["key"].encode()
            with patch.object(bridge.subprocess, "run") as run:
                run.return_value = Mock(returncode=0, stdout=b"wrong", stderr=b"")
                with self.assertRaises(ValueError):
                    bridge.preview("sample", "示例", line, self.fp, False)
                run.return_value.stdout = (f"{bridge.ADMIN}@{bridge.HOST} → 标准账户 sample（示例）\n"
                                           f"请与同事独立核对指纹 {self.fp}").encode()
                result = bridge.preview(request["user"], request["name"], line, self.fp, False)
                self.assertEqual(result["fingerprint"], self.fp)
                args = run.call_args.args[0]
                self.assertIn("-T", args)
                self.assertEqual(shlex.split(args[-1])[-1], "preview")
                self.assertIs(run.call_args.kwargs["stdin"], bridge.subprocess.DEVNULL)
                make.assert_called()

    def test_create_and_delete_keep_tty_and_do_not_supply_confirmation(self):
        for action in ("create", "delete"):
            argv = bridge.prepare(dict(self.request, action=action, demo=False,
                                       fingerprint=self.fp, snapshot="f"*64))
            self.assertEqual(argv[:4], ["/usr/bin/ssh", "-tt", "-e", "none"])
            for option in transport.SSH_OPTIONS:
                self.assertIn(option, argv)
            self.assertEqual(argv[-4:-1], ["-l", bridge.ADMIN, bridge.SSH_ALIAS])
            program = shlex.split(argv[-1])
            self.assertTrue(program[5].startswith(bridge.QUIET_TTY))
            compile(program[5], "<remote>", "exec")
            if action == "create":
                self.assertEqual(program[-1], "apply")
                args = json.loads(base64.b64decode(program[-2]))
                self.assertEqual(args[:2], ["sample", "示例"])
                self.assertNotIn("manager-offline-test", args[2])
                self.assertEqual(args[3], self.fp)
            else:
                payload = json.loads(base64.b64decode(program[-1]))
                self.assertEqual(payload, dict(user="sample", action="delete", phase="apply", preview_digest="f"*64))

    def test_stale_app_snapshot_stops_before_confirmation(self):
        backend = FakeBackend()
        plan = remote.build_delete_plan(backend, "demo")
        self.assertTrue(plan["eligible"])
        with contextlib.ExitStack() as stack:
            for stream in (remote.sys.stdin, remote.sys.stdout, remote.sys.stderr):
                stack.enter_context(patch.object(stream, "isatty", return_value=True))
            confirm = stack.enter_context(patch.object(remote, "confirmation"))
            execute = stack.enter_context(patch.object(remote.os, "execv"))
            with self.assertRaisesRegex(ValueError, "预演不符"):
                remote.delete_apply(backend, dict(user="demo", preview_digest="0"*64))
            confirm.assert_not_called()
            execute.assert_not_called()

    def test_real_tty_confirmation_without_ssh_or_sudo(self):
        import os
        import pty
        import select
        import subprocess
        import sys
        import termios
        import time
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        for action, prompt in [("create", "CREATE sample"), ("delete", "DELETE sample")]:
            with self.subTest(action=action):
                script = bridge.QUIET_TTY + """
import sys
sys.path.insert(0, sys.argv[1])
from macOS.app_bridge import add
from studio_manager import remote
if sys.argv[2] == 'create':
    with add['private_terminal']() as fd:
        answer = add['answer'](fd, '确认新建请输入 CREATE sample（不回显），其他输入取消：')
        assert answer == b'CREATE sample'
else:
    with remote.private_terminal() as fd:
        remote.confirmation(fd, 'DELETE sample')
"""
                master, slave = pty.openpty()
                try:
                    with subprocess.Popen([sys.executable, "-I", "-B", "-c", script, str(root), action],
                                          stdin=slave, stdout=slave, stderr=slave) as child:
                        try:
                            seen = b""
                            end = time.monotonic() + 5
                            while "其他输入取消：".encode() not in seen:
                                self.assertTrue(select.select([master], [], [], max(0, end-time.monotonic()))[0])
                                seen += os.read(master, 4096)
                            self.assertIn(prompt.encode(), seen)
                            self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
                            os.write(master, (prompt + "\n").encode())
                            # macOS TCSAFLUSH waits until the terminal consumer has
                            # drained the final newline and bracketed-paste reset.
                            tail = b""
                            while child.poll() is None and time.monotonic() < end:
                                if select.select([master], [], [], 0.05)[0]:
                                    tail += os.read(master, 4096)
                            self.assertEqual(child.poll(), 0, tail)
                            self.assertNotIn(prompt.encode(), tail)
                            self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
                        finally:
                            if child.poll() is None:
                                child.kill()
                finally:
                    os.close(master)
                    os.close(slave)

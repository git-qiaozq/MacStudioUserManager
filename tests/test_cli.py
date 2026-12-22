import hashlib
import json
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from studio_manager import cli, transport

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "mac-studio-user"
LEGACY = ROOT / "mac-studio-add-user"


def run_cli(*args, input_text=None):
    return subprocess.run([str(CLI), *args], input=input_text, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)


class OfflineCliTests(unittest.TestCase):
    def test_simulation_list_and_detail_json(self):
        listing = run_cli("--simulate", "list", "--json")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        data = json.loads(listing.stdout)
        self.assertTrue(data["simulation"])
        self.assertIn("demo", [item["user"] for item in data["users"]])
        detail = run_cli("--simulate", "detail", "demo", "--json")
        self.assertEqual(detail.returncode, 0, detail.stderr)
        self.assertNotIn("BEGIN", detail.stdout)
        self.assertIn("SHA256:SIMULATION", detail.stdout)

    def test_delete_defaults_to_preview_and_protects_reserved(self):
        preview = run_cli("--simulate", "delete", "demo", "--json")
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertTrue(json.loads(preview.stdout)["eligible"])
        protected = run_cli("--simulate", "delete", "reserved", "--json")
        self.assertEqual(protected.returncode, 0, protected.stderr)
        result = json.loads(protected.stdout)
        self.assertFalse(result["eligible"])
        self.assertIn("指定保护账户", result["blockers"])

    def test_simulation_refuses_apply(self):
        result = run_cli("--simulate", "delete", "demo", "--apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("模拟模式永远不执行正式删除", result.stderr)

    def test_main_menu_starts_and_exits(self):
        result = run_cli("--simulate", input_text="0\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Mac Studio 用户管理", result.stdout)
        self.assertIn("本地模拟模式", result.stdout)

    @mock.patch("studio_manager.cli.client.legacy_add")
    def test_add_delegates_legacy_mode_and_position_arguments(self, legacy_add):
        cli.main(["add", "--dry-run", "demo", "demo.pub", "演示用户"])
        legacy_add.assert_called_once_with(["--dry-run", "demo", "demo.pub", "演示用户"])

    def test_cli_script_digest_and_help(self):
        digest = hashlib.sha256(LEGACY.read_bytes()).hexdigest()
        self.assertEqual(digest, "c6c627c780cd3859a53b5c96dcba050d8a8fcf6bffc86a630087ce00d6ea9b08")
        help_result = subprocess.run([str(LEGACY), "--help"], text=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("--dry-run", help_result.stdout)
        self.assertIn("CREATE", help_result.stdout)
        self.assertIn("公钥.pub", help_result.stdout)


class TransportConstructionTests(unittest.TestCase):
    def test_ssh_uses_fixed_safe_options_and_no_shell(self):
        request = {"action": "detail", "user": "demo;not-a-command"}
        argv = transport.remote_arguments(request)
        self.assertEqual(argv[0], "/usr/bin/ssh")
        self.assertIn("-oStrictHostKeyChecking=yes", argv)
        self.assertIn("-oForwardAgent=no", argv)
        self.assertIn("-oBatchMode=yes", argv)
        self.assertNotIn("demo;not-a-command", argv)  # 身份在编码 JSON 中，且远端再校验

    @mock.patch("studio_manager.transport.subprocess.run")
    def test_read_uses_devnull_and_parses_safe_json(self, run):
        run.return_value.stdout = b'{"schema":1,"action":"list","users":[]}'
        run.return_value.stderr = b""
        run.return_value.returncode = 0
        result = transport.read({"action": "list"})
        self.assertEqual(result["users"], [])
        kwargs = run.call_args.kwargs
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertFalse(kwargs.get("shell", False))

    @mock.patch("studio_manager.transport.subprocess.run")
    def test_remote_error_is_not_treated_as_success(self, run):
        run.return_value.stdout = b""
        run.return_value.stderr = "已停止：保护条件".encode()
        run.return_value.returncode = 1
        with self.assertRaisesRegex(ValueError, "保护条件"):
            transport.read({"action": "list"})


if __name__ == "__main__":
    unittest.main()

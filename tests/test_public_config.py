import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from studio_manager import constants, transport


class PublicConfigTests(unittest.TestCase):
    def test_unconfigured_never_prepares_ssh(self):
        with patch.object(constants, 'TARGET', None), patch.object(transport.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, '设置 SSH'):
                transport.read({'action': 'list'})
            run.assert_not_called()

    def test_configuration_cannot_contain_credentials_or_command_flags(self):
        for change in [{'alias': '-oSomething'}, {'host': 'bad host'}, {'admin': 'root'},
                       {'team': 'admin'}, {'protected': ['first\nsecond']}, {'password': ''}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                constants.validate_target({**constants.DEMO, **change})

    def test_access_mode_and_protected_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'target.json'
            self.assertIsNone(constants.load_target(p))
            p.write_text(json.dumps(constants.DEMO))
            p.chmod(0o644)
            with self.assertRaises(ValueError):
                constants.load_target(p)
            p.chmod(0o600)
            self.assertEqual(constants.load_target(p), constants.DEMO)
        ns = {'__name__': 'studio_remote'}
        exec(constants.bind_source(constants.REMOTE_SOURCE.read_bytes()), ns)
        self.assertIn('指定保护账户', ns['protection_reasons']('reserved', 7102, False, True, 'labadmin'))

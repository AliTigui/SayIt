import tempfile
import unittest
from pathlib import Path
from check_crypto_advisories import inspect, patched, main
from unittest.mock import patch


class CryptoGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'fuzz').mkdir()
        (self.root / 'deny.toml').write_text('[advisories]\nignore = []\n')
        self.write('Cargo.lock', [('crypto-bigint', '0.7.6'), ('rsa', '0.10.0')])
        self.write('fuzz/Cargo.lock', [('crypto-bigint', '0.7.11'), ('rsa', '0.10.1')])

    def write(self, path, packages):
        (self.root / path).write_text('version = 4\n' + ''.join(f'\n[[package]]\nname = "{n}"\nversion = "{v}"\n' for n, v in packages))

    def test_patched(self):
        self.assertTrue(inspect(self.root)['pass'])

    def test_numeric_not_lexical(self):
        self.assertTrue(patched('0.7.11', (0, 7, 6)))
        self.assertFalse(patched('0.7.5', (0, 7, 6)))
        self.assertFalse(patched('0.9.10', (0, 10, 0)))

    def test_prerelease_and_malformed(self):
        for v in ('0.10.0-rc.1', '1.0.0-rc.1', '0.10', '00.10.0', 'garbage'):
            self.assertFalse(patched(v, (0, 10, 0)))
        self.assertTrue(patched('0.10.0+build.1', (0, 10, 0)))

    def test_coexisting_vulnerable_version(self):
        self.write('Cargo.lock', [('crypto-bigint', '0.7.11'), ('crypto-bigint', '0.5.5')])
        self.assertFalse(inspect(self.root)['pass'])

    def test_fuzz_only_vulnerability(self):
        self.write('fuzz/Cargo.lock', [('rsa', '0.9.10')])
        report = inspect(self.root)
        self.assertEqual(len(report['errors']), 1)
        self.assertIn('fuzz/Cargo.lock', report['errors'][0])

    def test_exception_rejected(self):
        (self.root / 'deny.toml').write_text('[advisories]\nignore = ["RUSTSEC-2023-0071"]\n')
        self.assertFalse(inspect(self.root)['pass'])

    def test_removal_allowed(self):
        for lock in ('Cargo.lock', 'fuzz/Cargo.lock'):
            self.write(lock, [('example', '1.0.0')])
        self.assertTrue(inspect(self.root)['pass'])

    def test_missing_lock_fails_closed(self):
        (self.root / 'fuzz/Cargo.lock').unlink()
        with patch('sys.argv', ['gate', '--root', str(self.root)]):
            self.assertEqual(main(), 2)

    def test_empty_lock_fails_closed(self):
        (self.root / 'fuzz/Cargo.lock').write_text('package = []\n')
        with patch('sys.argv', ['gate', '--root', str(self.root)]):
            self.assertEqual(main(), 2)


if __name__ == '__main__':
    unittest.main()

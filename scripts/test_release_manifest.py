import subprocess
import tempfile
import unittest
from pathlib import Path

from release_manifest import create, sign, verify, verify_file, expected_assets, MANIFEST, SIGNATURE


class ReleaseManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.dist = root / 'dist'
        self.dist.mkdir()
        self.key = root / 'TEST-ONLY.key'
        self.public = root / 'TEST-ONLY.pub'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(self.key)], check=True)
        subprocess.run(['openssl', 'pkey', '-in', str(self.key), '-pubout', '-out', str(self.public)], check=True)
        self.identity = ('test/example', 'v0.1.0', 'a' * 40)
        for name in expected_assets('0.1.0'):
            (self.dist / name).write_bytes(('synthetic fixture: ' + name).encode())

    def signed(self):
        create(self.dist, *self.identity)
        sign(self.dist, self.key)

    def check(self):
        verify(self.dist, self.public, *self.identity)

    def test_valid(self):
        self.signed()
        self.check()

    def test_modified_payload(self):
        self.signed()
        (self.dist / 'NOTICE.md').write_text('tampered')
        with self.assertRaises(ValueError): self.check()

    def test_missing_payload(self):
        self.signed()
        (self.dist / 'NOTICE.md').unlink()
        with self.assertRaises(ValueError): self.check()

    def test_added_payload(self):
        self.signed()
        (self.dist / 'extra.exe').write_bytes(b'extra')
        with self.assertRaises(ValueError): self.check()

    def test_wrong_commit(self):
        self.signed()
        with self.assertRaises(ValueError): verify(self.dist, self.public, *self.identity[:2], 'b' * 40)

    def test_modified_manifest(self):
        self.signed()
        with (self.dist / MANIFEST).open('ab') as f: f.write(b' ')
        with self.assertRaises(subprocess.CalledProcessError): self.check()

    def test_wrong_key(self):
        self.signed()
        other = self.key.with_name('OTHER.key')
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(other)], check=True)
        subprocess.run(['openssl', 'pkey', '-in', str(other), '-pubout', '-out', str(self.public)], check=True)
        with self.assertRaises(subprocess.CalledProcessError): self.check()

    def test_missing_signature(self):
        self.signed()
        (self.dist / SIGNATURE).unlink()
        with self.assertRaises(ValueError): self.check()

    def test_incomplete_inventory(self):
        (self.dist / 'NOTICE.md').unlink()
        with self.assertRaises(ValueError): create(self.dist, *self.identity)

    def test_symlink(self):
        self.signed()
        (self.dist / 'NOTICE.md').unlink()
        (self.dist / 'NOTICE.md').symlink_to(self.public)
        with self.assertRaises(ValueError): self.check()

    def test_partial_download(self):
        self.signed()
        for name in expected_assets('0.1.0') - {'NOTICE.md'}:
            (self.dist / name).unlink()
        verify_file(self.dist, self.public, *self.identity, 'NOTICE.md')
        with self.assertRaises(ValueError): self.check()
        with self.assertRaises(ValueError): verify_file(self.dist, self.public, *self.identity, '../NOTICE.md')
        (self.dist / 'NOTICE.md').write_text('changed')
        with self.assertRaises(ValueError): verify_file(self.dist, self.public, *self.identity, 'NOTICE.md')

    def test_wrong_algorithm(self):
        create(self.dist, *self.identity)
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', str(self.key)], check=True)
        with self.assertRaises(ValueError): sign(self.dist, self.key)


if __name__ == '__main__':
    unittest.main()

import contextlib
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from check_locked_graphs import compare, identity_sets
from run_locked_command import guarded


class LockPolicyTests(unittest.TestCase):
    def test_identical(self):
        a = {'x': {('1', 'registry', 'abc')}}
        self.assertEqual(compare(a, a, {'x'}), {})

    def test_version_mismatch(self):
        self.assertIn('x', compare({'x': {('1', 'r', 'a')}}, {'x': {('2', 'r', 'a')}}, {'x'}))

    def test_checksum_mismatch(self):
        self.assertIn('x', compare({'x': {('1', 'r', 'a')}}, {'x': {('1', 'r', 'b')}}, {'x'}))

    def test_source_mismatch(self):
        self.assertIn('x', compare({'x': {('1', 'r', 'a')}}, {'x': {('1', 'git', 'a')}}, {'x'}))

    def test_workspace_only_dependency_allowed(self):
        self.assertEqual(compare({'x': {('1', 'r', 'a')}}, {}, {'x'}), {})

    def test_multiple_versions_detected(self):
        a = {'x': {('1', 'r', 'a'), ('2', 'r', 'b')}}
        self.assertIn('x', compare(a, {'x': {('2', 'r', 'b')}}, {'x'}))

    def test_guard_success_failure_and_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'Cargo.lock'
            path.write_bytes(b'original')
            self.assertEqual(guarded(['fake'], tmp, [path], lambda *a, **k: subprocess.CompletedProcess(a, 0)), 0)
            self.assertEqual(guarded(['fake'], tmp, [path], lambda *a, **k: subprocess.CompletedProcess(a, 7)), 7)
            def change(*a, **k):
                path.write_bytes(b'modified')
                return subprocess.CompletedProcess(a, 0)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(guarded(['fake'], tmp, [path], change), 1)
            self.assertEqual(path.read_bytes(), b'modified')

    def test_duplicate_and_empty_locks_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'Cargo.lock'
            path.write_text('package=[]')
            with self.assertRaises(ValueError):
                identity_sets(path)
            path.write_text('[[package]]\nname="x"\nversion="1"\n[[package]]\nname="x"\nversion="1"\n')
            with self.assertRaises(ValueError):
                identity_sets(path)


if __name__ == '__main__':
    unittest.main()

import tempfile
import unittest
from pathlib import Path
import sys
from unittest.mock import patch
from run_system_validation import verdict, test_counts, run
from network_privacy_harness import observation_complete, endpoint_hits, syscall_hits

TRACE = 'socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3\n'
CAPTURE = 'tcpdump: listening on any, link-type LINUX_SLL2\n1 packet captured\n0 packets dropped by kernel\n'

class SystemValidationTests(unittest.TestCase):
    def test_nonzero_exit(self):
        self.assertEqual(verdict(1, '', 'rust-tests'), 'FAIL')
    def test_zero_tests_rejected(self):
        self.assertEqual(verdict(0, 'test result: ok. 0 passed; 0 failed; 0 ignored;', 'rust-tests'), 'INCONCLUSIVE')
    def test_nonzero_tests_pass(self):
        self.assertEqual(verdict(0, 'test result: ok. 5 passed; 0 failed; 1 ignored;', 'rust-tests'), 'PASS')
    def test_failed_summary_overrides_exit_zero(self):
        self.assertEqual(verdict(0, 'test result: ok. 1 passed; 0 failed; 0 ignored;\ntest result: FAILED. 0 passed; 0 failed; 0 ignored;', 'rust-tests'), 'FAIL')
    def test_failed_count_overrides_exit_zero(self):
        self.assertEqual(verdict(0, 'test result: FAILED. 2 passed; 1 failed; 0 ignored;', 'rust-tests'), 'FAIL')
    def test_non_summary_text_not_counted(self):
        self.assertEqual(verdict(0, 'debug: test result: ok. 1 passed; 0 failed; 0 ignored;', 'rust-tests'), 'INCONCLUSIVE')
    def test_unknown_mode_rejected(self):
        with self.assertRaises(ValueError):
            verdict(0, '', 'unknown')
    def test_actual_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run('timeout', [sys.executable, '-c', 'import time; time.sleep(5)'], Path(tmp), 0.1, 'rust-tests')
            self.assertEqual(result['status'], 'INCONCLUSIVE')
            self.assertIsNone(result['exit_code'])
    def test_counts_multiple_binaries(self):
        self.assertEqual(test_counts('test result: ok. 2 passed; 0 failed; 1 ignored;\ntest result: ok. 3 passed; 0 failed; 0 ignored;')['passed'], 5)
    def test_live_requires_delivery(self):
        self.assertEqual(verdict(0, 'TWO_INSTANCE result=PASS', 'live-tor'), 'INCONCLUSIVE')
        self.assertEqual(verdict(0, 'TWO_INSTANCE connected a_sees_b=true b_sees_a=true\nTWO_INSTANCE bidirectional=true elapsed_ms=123\nTWO_INSTANCE result=PASS', 'live-tor'), 'PASS')
    def test_missing_tool(self):
        with tempfile.TemporaryDirectory() as tmp, patch('run_system_validation.shutil.which', return_value=None):
            result = run('x', ['missing'], Path(tmp), 2, 'rust-tests', prerequisites=('missing',))
            self.assertEqual(result['status'], 'BLOCKED')
            self.assertTrue((Path(tmp)/'x.txt').is_file())
    def test_actual_subprocess(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run('x', [sys.executable, '-c', 'print("test result: ok. 1 passed; 0 failed; 0 ignored;")'], Path(tmp), 5, 'rust-tests')
            self.assertEqual(r['status'], 'PASS')
    def test_capture_requires_both_channels(self):
        self.assertTrue(observation_complete(CAPTURE, TRACE))
        self.assertFalse(observation_complete('', TRACE))
        self.assertFalse(observation_complete(CAPTURE, ''))
    def test_dropped_packets_and_unreadable_trace(self):
        self.assertFalse(observation_complete(CAPTURE.replace('0 packets dropped', '2 packets dropped'), TRACE))
        self.assertFalse(observation_complete(CAPTURE, TRACE+'unreadable trace file'))
    def test_synthetic_leak_detectors(self):
        self.assertTrue(endpoint_hits('IP 10.99.0.1.1111 > 10.99.0.2.4001: Flags [S]'))
        self.assertTrue(endpoint_hits('IP6 fd00:99::1.1111 > fd00:99::2.4001: UDP'))
        self.assertTrue(syscall_hits('connect(3, {sa_family=AF_INET, sin_addr=inet_addr("10.99.0.2")}, 16) = -1'))
        self.assertTrue(syscall_hits('bind(3, {sa_family=AF_INET6}, 28) = 0'))

if __name__ == '__main__':
    unittest.main()

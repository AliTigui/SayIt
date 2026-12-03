import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from run_fuzz_campaign import campaign, classify, inventory, parse_stats, run_process


class CampaignTests(unittest.TestCase):
    def test_reported_stats(self):
        stats=parse_stats(['#123 DONE cov: 42 ft: 73 corp: 5/30b\n','Done 123 runs in 30 second(s)\n','stat::number_of_executed_units: 123\n'])
        self.assertEqual(stats['coverage_counter_reported'],42)
        self.assertEqual(stats['features_reported'],73)
        self.assertEqual(stats['executed_units'],123)
        self.assertEqual(classify(0,False,stats,{'files':0},30),'COMPLETED_NO_REPORTED_CRASH')

    def test_success_without_fuzzer_stats_is_incomplete(self):
        self.assertEqual(classify(0,False,parse_stats(['build succeeded']),{'files':0},30),'INCOMPLETE')

    def test_short_duration_is_incomplete(self):
        stats=parse_stats(['#20 DONE cov: 9 ft: 10\n','Done 20 runs in 2 second(s)\n'])
        self.assertEqual(classify(0,False,stats,{'files':0},30),'INCOMPLETE')

    def test_failure_timeout_and_artifact(self):
        stats=parse_stats(['#12 DONE cov: 2 ft: 3\n','Done 12 runs in 30 second(s)\n'])
        for status, timeout, files in [(1,False,0),(0,True,0),(0,False,1)]:
            self.assertEqual(classify(status,timeout,stats,{'files':files},30),'FAILED_OR_BLOCKED')

    def test_inventory_digest(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'a').write_bytes(b'abc')
            actual=inventory(p)
            self.assertEqual(actual['files'],1)
            self.assertEqual(actual['bytes'],3)
            self.assertEqual(actual['entries'][0]['sha256'],'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')

    def test_missing_cargo_records_no_fuzz_execution(self):
        with tempfile.TemporaryDirectory() as d, patch('run_fuzz_campaign.shutil.which',return_value=None):
            result=campaign('fuzz_pairwise_lifecycle',Path(d),30,1,128)
            self.assertEqual(result['status'],'FAILED_OR_BLOCKED')
            self.assertEqual(result['returncode'],127)
            self.assertIsNone(result['reported_stats']['executed_units'])
            self.assertEqual(result['initial_corpus'],result['final_corpus'])

    def test_process_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            result=run_process([sys.executable,'-c','import time; time.sleep(20)'],Path(d)/'log',1)
            self.assertEqual(result[:2],(124,True))

    def test_process_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'log'
            result=run_process([sys.executable,'-c','print("synthetic log"); raise SystemExit(3)'],path,5)
            self.assertEqual(result[:2],(3,False))
            self.assertIn('synthetic log',path.read_text())

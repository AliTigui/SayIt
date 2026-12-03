import unittest
from trace_advisory_paths import trace


class AdvisoryPathTests(unittest.TestCase):
    def test_versioned_edges_and_shortest_path(self):
        packages = [{'name':'p2p-app','version':'1','dependencies':['a']},
                    {'name':'a','version':'1','dependencies':['crypto-bigint 0.5.5']},
                    {'name':'crypto-bigint','version':'0.5.5'},
                    {'name':'crypto-bigint','version':'0.7.11'}]
        result = trace(packages)
        self.assertEqual(len(result), 1)
        self.assertEqual([k[0] for k in result[0]['shortest_local_package_paths'][0]], ['p2p-app','a','crypto-bigint'])
    def test_source_disambiguation(self):
        packages = [{'name':'p2p-app','version':'1','dependencies':['rsa 0.9.10 (registry+x)']},
                    {'name':'rsa','version':'0.9.10','source':'registry+x'},
                    {'name':'rsa','version':'0.9.10','source':'git+y'}]
        result = trace(packages)
        self.assertFalse(result[0]['shortest_local_package_paths'])
        self.assertEqual(len(result[1]['shortest_local_package_paths']), 1)
    def test_ambiguous_edge_rejected(self):
        with self.assertRaises(ValueError):
            trace([{'name':'p2p-app','version':'1','dependencies':['rsa']}, {'name':'rsa','version':'0.9.10'}, {'name':'rsa','version':'0.10.0'}])
    def test_missing_edge_rejected(self):
        with self.assertRaises(ValueError):
            trace([{'name':'p2p-app','version':'1','dependencies':['missing']}])
    def test_cycles(self):
        result = trace([{'name':'p2p-app','version':'1','dependencies':['rsa','a']}, {'name':'a','version':'1','dependencies':['p2p-app']}, {'name':'rsa','version':'0.9.10'}])
        self.assertEqual(result[0]['transitive_ancestor_count'], 2)

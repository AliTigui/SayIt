import json
import tempfile
import unittest
from pathlib import Path
from audit_inventory import inventory, validate_claims, verify


class AuditInventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root/'audit').mkdir()
        (self.root/'source.txt').write_text('marker\n')
        self.claims = [{'id':'C1','status':'SOURCE_ONLY','claim':'fixture','source':[{'path':'source.txt','anchor':'marker','line':1}],'evidence':['source.txt'],'acceptance':'test','limitations':'fixture'}]
        self.save_claims()
        self.save_manifest()

    def save_claims(self):
        (self.root/'audit/claims.json').write_text(json.dumps(self.claims))

    def save_manifest(self):
        (self.root/'audit/SNAPSHOT.json').write_text(json.dumps({'sha256':inventory(self.root)}))

    def test_valid(self):
        self.assertEqual(verify(self.root), (1,2))

    def test_altered(self):
        (self.root/'source.txt').write_text('marker changed\n')
        with self.assertRaisesRegex(ValueError, 'inventory mismatch'):
            verify(self.root)

    def test_unexpected(self):
        (self.root/'extra').write_text('new')
        with self.assertRaisesRegex(ValueError, 'inventory mismatch'):
            verify(self.root)

    def test_stale_anchor(self):
        self.claims[0]['source'][0]['line']=2
        self.save_claims()
        with self.assertRaisesRegex(ValueError, 'stale anchor'):
            validate_claims(self.root)

    def test_missing_evidence(self):
        self.claims[0]['evidence']=['missing']
        self.save_claims()
        with self.assertRaisesRegex(ValueError, 'missing file'):
            validate_claims(self.root)

    def test_path_traversal(self):
        self.claims[0]['evidence']=['../source.txt']
        self.save_claims()
        with self.assertRaisesRegex(ValueError, 'unsafe path'):
            validate_claims(self.root)

    def test_unsupported_assurance(self):
        self.claims[0]['status']='INDEPENDENTLY_VALIDATED'
        self.save_claims()
        with self.assertRaisesRegex(ValueError, 'invalid claim'):
            validate_claims(self.root)

    def test_duplicate_claim(self):
        self.claims.append(self.claims[0])
        self.save_claims()
        with self.assertRaisesRegex(ValueError, 'invalid claim'):
            validate_claims(self.root)

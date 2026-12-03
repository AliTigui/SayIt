"""Actual V17 SQL tests with dummy ciphertext (not cryptographic validation)."""
import sqlite3
import unittest
from test_private_metadata_schema import ROOT, LEGACY, execute_sql, sql_constant

V17 = (ROOT / 'crates/storage/src/contact_metadata.rs').read_text()
TABLES = {
    'trusted_contacts': ('state', ''),
    'contact_onion_routes': ('state,generation', 'state,generation'),
    'pairwise_identities': ('state,generation', 'state,generation'),
    'pairwise_routes': ('state,generation', 'state,generation'),
    'pairwise_remote_peers': ('generation', 'generation'),
}

class ContactMetadataTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:', isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.execute('PRAGMA secure_delete=ON')
        self.db.execute('CREATE TABLE migrations(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)')
        for i in range(1,14):
            execute_sql(self.db, sql_constant(LEGACY, f'SCHEMA_V{i}'))
        self.db.executemany('INSERT INTO migrations VALUES (?, 123456789)', [(i,) for i in range(1,17)])
        for table, (old, _) in TABLES.items():
            fields = old.split(',')
            vals = [0 if col == 'state' else 1 for col in fields]
            self.db.execute(f'INSERT INTO {table}(rowid,blind_index,ciphertext,updated_at,{old}) VALUES (7,?,?,?,{",".join("?" for _ in vals)})', (b'i'*32,b'payload',123456789,*vals))
        self.db.execute('INSERT INTO local_onion_rotation VALUES (1,?,0,1,123456789)', (b'rotation',))

    def migrate(self, finish=True):
        self.db.execute('BEGIN IMMEDIATE')
        execute_sql(self.db, sql_constant(V17, 'MIGRATION_START'))
        for table, (_, new) in TABLES.items():
            extra = ','+new if new else ''
            self.db.execute(f'INSERT INTO {table}(rowid,blind_index,ciphertext,encrypted_updated_at{extra}) SELECT rowid,blind_index,ciphertext,?{extra} FROM {table}_v16', (b'x'*48,))
        if finish:
            execute_sql(self.db, sql_constant(V17, 'MIGRATION_FINISH'))

    def test_preservation_and_minimization(self):
        self.migrate(); self.db.commit()
        for table, (_, new) in TABLES.items():
            extra = ','+new if new else ''
            expected = (7,b'i'*32,b'payload',b'x'*48) + tuple(0 if x=='state' else 1 for x in new.split(',') if x)
            self.assertEqual(self.db.execute(f'SELECT rowid,blind_index,ciphertext,encrypted_updated_at{extra} FROM {table}').fetchone(), expected)
            with self.assertRaises(sqlite3.OperationalError): self.db.execute(f'SELECT updated_at FROM {table}')
        for query in ('SELECT state FROM trusted_contacts', 'SELECT created_at FROM profile', 'SELECT updated_at FROM local_onion_rotation'):
            with self.assertRaises(sqlite3.OperationalError): self.db.execute(query)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM migrations WHERE applied_at != 0').fetchone(), (0,))
        self.assertEqual(self.db.execute('SELECT MAX(version) FROM migrations').fetchone(), (17,))
        self.assertEqual(self.db.execute('SELECT ciphertext,state,generation FROM local_onion_rotation').fetchone(), (b'rotation',0,1))
        self.assertEqual(self.db.execute('PRAGMA integrity_check').fetchone(), ('ok',))

    def test_reject_invalid_time_types(self):
        self.migrate(); self.db.commit()
        for table in TABLES:
            for invalid in (0, None, b'x'*47, b'x'*49, 'x'*48):
                with self.assertRaises(sqlite3.IntegrityError):
                    self.db.execute(f'UPDATE {table} SET encrypted_updated_at=?', (invalid,))

    def test_full_transaction_rollback(self):
        self.migrate(); self.db.rollback()
        for table in TABLES:
            self.assertEqual(self.db.execute(f'SELECT rowid,updated_at FROM {table}').fetchone(), (7,123456789))
        self.assertEqual(self.db.execute('SELECT MAX(version) FROM migrations').fetchone(), (16,))
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM sqlite_master WHERE name LIKE ?', ('%_v16',)).fetchone(), (0,))
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM migrations WHERE applied_at=123456789').fetchone(), (16,))
        self.assertEqual(self.db.execute('PRAGMA integrity_check').fetchone(), ('ok',))

    def test_duplicate_trust_index_rejected(self):
        self.migrate(False)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute('INSERT INTO trusted_contacts VALUES (?,?,?)', (b'i'*32,b'other',b'x'*48))
        self.db.rollback()

if __name__ == '__main__': unittest.main()

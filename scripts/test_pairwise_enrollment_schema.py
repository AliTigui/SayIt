"""SQLite-only tests of V16 ledger SQL; ciphertext is synthetic."""
import re
import sqlite3
import unittest
from test_private_metadata_schema import ROOT, LEGACY, sql_constant, execute_sql

SOURCE = (ROOT / 'crates/storage/src/lib/part_2_impl_1.rs').read_text()
CREATE = re.search(r'tx.execute_batch\("(CREATE TABLE pairwise_enrollment .*?;)"\)', SOURCE, re.S).group(1)
DELETE = re.findall(r'tx.execute\("(DELETE FROM pairwise_(?:remote_peers|routes|identities) WHERE blind_index=\?1)"', SOURCE)

class PairwiseEnrollmentSchemaTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:', isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.execute('CREATE TABLE migrations(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)')
        for i in range(1,14):
            execute_sql(self.db, sql_constant(LEGACY, f'SCHEMA_V{i}'))
            self.db.execute('INSERT INTO migrations VALUES (?,0)', (i,))
        self.db.execute('INSERT INTO migrations VALUES(15,0)')

    def migrate(self):
        self.db.execute(CREATE)
        self.db.execute('INSERT INTO pairwise_enrollment(id,ledger) VALUES(1,?)', (b'x'*40,))
        self.db.execute('INSERT INTO migrations(version,applied_at) VALUES(16,0)')

    def test_schema_bounds_and_singleton(self):
        self.migrate()
        for value in (None, 42, 'x'*40, b'x'*39, b'x'*262185):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute('UPDATE pairwise_enrollment SET ledger=? WHERE id=1', (value,))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute('INSERT INTO pairwise_enrollment VALUES(2,?)', (b'x'*40,))
        self.db.execute('UPDATE pairwise_enrollment SET ledger=? WHERE id=1', (b'x'*262184,))

    def test_migration_rollback(self):
        self.db.execute('BEGIN IMMEDIATE')
        self.migrate()
        self.db.rollback()
        self.assertEqual(self.db.execute('SELECT MAX(version) FROM migrations').fetchone(), (15,))
        with self.assertRaises(sqlite3.OperationalError):
            self.db.execute('SELECT ledger FROM pairwise_enrollment')

    def test_deletion_keeps_ledger_and_rolls_back_together(self):
        self.migrate()
        for table, vals in [('pairwise_identities', (b'i'*32,b'cipher',2,1,0)),
                            ('pairwise_routes', (b'r'*32,b'cipher',2,1,0)),
                            ('pairwise_remote_peers',(b'p'*32,b'cipher',1,0))]:
            self.db.execute(f'INSERT INTO {table} VALUES('+','.join('?' for _ in vals)+')',vals)
        self.assertEqual(len(DELETE),3)
        for commit in (False,True):
            self.db.execute('BEGIN IMMEDIATE')
            self.db.execute('UPDATE pairwise_enrollment SET ledger=? WHERE id=1', (b'y'*104,))
            for sql,key in zip(DELETE,(b'p'*32,b'r'*32,b'i'*32)):
                self.db.execute(sql,(key,))
            if commit:
                self.db.commit()
            else:
                self.db.rollback()
            for table in ('pairwise_identities','pairwise_routes','pairwise_remote_peers'):
                self.assertEqual(self.db.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0], 0 if commit else 1)
            self.assertEqual(self.db.execute('SELECT length(ledger) FROM pairwise_enrollment').fetchone(), (104 if commit else 40,))

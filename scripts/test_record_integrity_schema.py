"""SQL-only V15 migration fixtures. No AEAD or Rust validation is implied."""
import sqlite3
import unittest
from test_private_metadata_schema import sql_constant, execute_sql, ROOT, LEGACY, V14

V15 = (ROOT / 'crates/storage/src/record_integrity.rs').read_text()

class RecordIntegritySchemaTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:', isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.execute('CREATE TABLE migrations(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)')
        for i in range(1,14):
            execute_sql(self.db, sql_constant(LEGACY, f'SCHEMA_V{i}'))
            self.db.execute('INSERT INTO migrations VALUES (?,0)', (i,))
        execute_sql(self.db, sql_constant(V14, 'MIGRATION_START'))
        execute_sql(self.db, sql_constant(V14, 'MIGRATION_FINISH'))
        self.db.execute('INSERT INTO messages(rowid,message_bi,conversation_bi,ciphertext,encrypted_inserted_at) VALUES(9,?,?,?,?)', (b'a'*32,b'b'*32,b'ciphertext',b't'*48))
        self.db.execute('BEGIN IMMEDIATE')
        execute_sql(self.db, sql_constant(V15,'MIGRATION_START'))

    def populate(self):
        self.db.execute('INSERT INTO messages(rowid,message_bi,conversation_bi,ciphertext,encrypted_inserted_at,record_auth) SELECT rowid, message_bi, conversation_bi, ciphertext, encrypted_inserted_at, ? FROM messages_v14', (b'a'*72,))
        self.db.execute('INSERT INTO authenticated_expiry VALUES(1,?)', (b'e'*48,))

    def test_migration_preserves_rows_and_requires_auth(self):
        self.populate()
        execute_sql(self.db, sql_constant(V15,'MIGRATION_FINISH'))
        self.db.commit()
        self.assertEqual(self.db.execute('SELECT rowid,ciphertext,length(record_auth) FROM messages').fetchone(), (9,b'ciphertext',72))
        self.assertEqual(self.db.execute('SELECT MAX(version) FROM migrations').fetchone(), (15,))
        self.assertEqual(self.db.execute('PRAGMA integrity_check').fetchone(), ('ok',))
        for invalid in (None, 7, 'x'*72, b'x'*71):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute('UPDATE messages SET record_auth=?', (invalid,))

    def test_invalid_expiry_blob_rejected(self):
        self.populate()
        for invalid in (None, 7, 'x'*48, b'x'*47):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute('UPDATE authenticated_expiry SET policy=?', (invalid,))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute('INSERT INTO authenticated_expiry VALUES(2,?)', (b'x'*48,))

    def test_rollback_restores_v14(self):
        self.populate()
        execute_sql(self.db, sql_constant(V15,'MIGRATION_FINISH'))
        self.db.rollback()
        self.assertEqual(self.db.execute('SELECT MAX(version) FROM migrations').fetchone(), (14,))
        self.assertEqual(self.db.execute('SELECT rowid,ciphertext FROM messages').fetchone(), (9,b'ciphertext'))
        with self.assertRaises(sqlite3.OperationalError):
            self.db.execute('SELECT record_auth FROM messages')
        with self.assertRaises(sqlite3.OperationalError):
            self.db.execute('SELECT policy FROM authenticated_expiry')

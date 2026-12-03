"""Exercise the actual V14 SQL on SQLite. Fake BLOBs are not crypto tests."""
import pathlib
import re
import sqlite3
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
LEGACY = (ROOT / 'crates/storage/src/lib/part_3.rs').read_text()
V14 = (ROOT / 'crates/storage/src/metadata.rs').read_text()


def sql_constant(source, name):
    return re.search(r'const ' + name + r': &str = "(.*?)";', source, re.S).group(1)


def execute_sql(conn, sql):
    # executescript() implicitly commits pending transactions. Execute the
    # actual statements individually instead, matching Rust execute_batch.
    pending = ''
    for line in sql.splitlines():
        pending += line + '\n'
        if sqlite3.complete_statement(pending):
            conn.execute(pending)
            pending = ''
    if pending.strip():
        raise ValueError('incomplete SQL')


class PrivateMetadataSchemaTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:', isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('PRAGMA secure_delete=ON')
        self.db.execute('CREATE TABLE migrations(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)')
        for i in range(1, 14):
            execute_sql(self.db, sql_constant(LEGACY, f'SCHEMA_V{i}'))
            self.db.execute('INSERT INTO migrations VALUES (?, 1)', (i,))
        self.db.execute('INSERT INTO messages VALUES (?, ?, ?, ?)', (b'a'*32, b'b'*32, b'payload', 123))
        self.db.execute('INSERT INTO attachments VALUES (?, ?, ?, ?)', (b'c'*32, b'key', b'metadata', 456))

    def start(self):
        self.db.execute('BEGIN IMMEDIATE')
        execute_sql(self.db, sql_constant(V14, 'MIGRATION_START'))

    def populate(self):
        # Deliberately use stand-in BLOBs: tests only schema and transactions.
        self.db.execute('INSERT INTO messages(rowid,message_bi,conversation_bi,ciphertext,encrypted_inserted_at) SELECT rowid,message_bi,conversation_bi,ciphertext,? FROM messages_v13', (b'x'*48,))
        self.db.execute('INSERT INTO attachments(rowid,attachment_bi,wrapped_key,encrypted_metadata,encrypted_inserted_at) SELECT rowid,attachment_bi,wrapped_key,encrypted_metadata,? FROM attachments_v13', (b'y'*48,))

    def finish(self):
        for table in ('messages', 'attachments'):
            self.assertEqual(self.db.execute(f'PRAGMA integrity_check({table})').fetchone(), ('ok',))
        execute_sql(self.db, sql_constant(V14, 'MIGRATION_FINISH'))
        self.db.commit()

    def test_schema_and_payload_preservation(self):
        self.start()
        self.populate()
        self.finish()
        self.assertEqual(self.db.execute('SELECT rowid,ciphertext FROM messages').fetchall(), [(1,b'payload')])
        self.assertEqual(self.db.execute('SELECT rowid,wrapped_key,encrypted_metadata FROM attachments').fetchall(), [(1,b'key',b'metadata')])
        self.assertEqual(self.db.execute('SELECT MAX(version) FROM migrations').fetchone(), (14,))
        self.assertEqual(self.db.execute('PRAGMA integrity_check').fetchone(), ('ok',))
        self.assertEqual(self.db.execute('PRAGMA index_info(messages_by_conversation)').fetchone()[2], 'conversation_bi')
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM sqlite_master WHERE name IN (\'messages_v13\',\'attachments_v13\')').fetchone(), (0,))

    def test_reject_integer_and_wrong_length(self):
        self.start()
        self.populate()
        self.finish()
        for table in ('messages','attachments'):
            for invalid in (123, 'x'*48, b'x'*47, None):
                with self.assertRaises(sqlite3.IntegrityError):
                    self.db.execute(f'UPDATE {table} SET encrypted_inserted_at=?', (invalid,))

    def test_legacy_sql_fails(self):
        self.start()
        self.populate()
        self.finish()
        for table in ('messages','attachments'):
            with self.assertRaises(sqlite3.OperationalError):
                self.db.execute(f'SELECT inserted_at FROM {table}')

    def test_transaction_rollback_preserves_v13(self):
        self.start()
        self.populate()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute('UPDATE attachments SET encrypted_inserted_at=123')
        self.db.rollback()
        self.assertEqual(self.db.execute('SELECT inserted_at FROM messages').fetchone(), (123,))
        self.assertEqual(self.db.execute('SELECT inserted_at FROM attachments').fetchone(), (456,))
        self.assertEqual(self.db.execute('SELECT MAX(version) FROM migrations').fetchone(), (13,))
        self.assertEqual(self.db.execute('PRAGMA integrity_check').fetchone(), ('ok',))

    def test_rollback_after_drop_and_version_update(self):
        self.start()
        self.populate()
        execute_sql(self.db, sql_constant(V14, 'MIGRATION_FINISH'))
        self.db.rollback()
        self.assertEqual(self.db.execute('SELECT inserted_at FROM messages').fetchone(), (123,))
        self.assertEqual(self.db.execute('SELECT MAX(version) FROM migrations').fetchone(), (13,))

    def test_disk_wal_and_main_file_sentinel(self):
        # SQL-only experiment with a synthetic 8-byte integer marker and dummy
        # ciphertext. This is not evidence of secure erasure or AEAD behavior.
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'fixture.db'
            disk = sqlite3.connect(path, isolation_level=None)
            try:
                self.db.backup(disk)
                self.assertEqual(disk.execute('PRAGMA journal_mode=WAL').fetchone(), ('wal',))
                disk.execute('PRAGMA secure_delete=ON')
                marker = bytes.fromhex('1122334455667788')
                disk.execute('UPDATE messages SET inserted_at=?', (int.from_bytes(marker, 'big'),))
                disk.execute('PRAGMA wal_checkpoint(TRUNCATE)')
                self.assertIn(marker, path.read_bytes())  # positive control
                disk.execute('BEGIN IMMEDIATE')
                execute_sql(disk, sql_constant(V14, 'MIGRATION_START'))
                disk.execute('INSERT INTO messages(rowid,message_bi,conversation_bi,ciphertext,encrypted_inserted_at) SELECT rowid,message_bi,conversation_bi,ciphertext,? FROM messages_v13', (b'x'*48,))
                disk.execute('INSERT INTO attachments(rowid,attachment_bi,wrapped_key,encrypted_metadata,encrypted_inserted_at) SELECT rowid,attachment_bi,wrapped_key,encrypted_metadata,? FROM attachments_v13', (b'y'*48,))
                execute_sql(disk, sql_constant(V14, 'MIGRATION_FINISH'))
                disk.commit()
                self.assertEqual(disk.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0], 0)
                self.assertNotIn(marker, path.read_bytes())
                wal = pathlib.Path(str(path) + '-wal')
                if wal.exists():
                    self.assertEqual(wal.stat().st_size, 0)
            finally:
                disk.close()


if __name__ == '__main__':
    unittest.main()

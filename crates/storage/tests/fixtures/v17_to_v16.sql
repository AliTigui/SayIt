-- Test-only downgrade of schema. Timestamp values are synthetic.
-- Trusted-contact fixture records must be Unverified (state 0).
BEGIN IMMEDIATE;
ALTER TABLE trusted_contacts RENAME TO trusted_contacts_v17;
CREATE TABLE trusted_contacts (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 3),
    updated_at INTEGER NOT NULL
);
INSERT INTO trusted_contacts(rowid,blind_index,ciphertext,state,updated_at) SELECT rowid,blind_index,ciphertext, 0,CASE rowid WHEN 1 THEN 200 ELSE 100 END FROM trusted_contacts_v17;
DROP TABLE trusted_contacts_v17;
ALTER TABLE contact_onion_routes RENAME TO contact_onion_routes_v17;
CREATE TABLE contact_onion_routes (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 2),
    generation INTEGER NOT NULL CHECK (generation > 0),
    updated_at INTEGER NOT NULL
);
INSERT INTO contact_onion_routes(rowid,blind_index,ciphertext,state, generation,updated_at) SELECT rowid,blind_index,ciphertext, state, generation,CASE rowid WHEN 1 THEN 200 ELSE 100 END FROM contact_onion_routes_v17;
DROP TABLE contact_onion_routes_v17;
ALTER TABLE pairwise_identities RENAME TO pairwise_identities_v17;
CREATE TABLE pairwise_identities (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 2),
    generation INTEGER NOT NULL CHECK (generation > 0),
    updated_at INTEGER NOT NULL
);
INSERT INTO pairwise_identities(rowid,blind_index,ciphertext,state, generation,updated_at) SELECT rowid,blind_index,ciphertext, state, generation,CASE rowid WHEN 1 THEN 200 ELSE 100 END FROM pairwise_identities_v17;
DROP TABLE pairwise_identities_v17;
ALTER TABLE pairwise_routes RENAME TO pairwise_routes_v17;
CREATE TABLE pairwise_routes (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 2),
    generation INTEGER NOT NULL CHECK (generation > 0),
    updated_at INTEGER NOT NULL
);
INSERT INTO pairwise_routes(rowid,blind_index,ciphertext,state, generation,updated_at) SELECT rowid,blind_index,ciphertext, state, generation,CASE rowid WHEN 1 THEN 200 ELSE 100 END FROM pairwise_routes_v17;
DROP TABLE pairwise_routes_v17;
ALTER TABLE pairwise_remote_peers RENAME TO pairwise_remote_peers_v17;
CREATE TABLE pairwise_remote_peers (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    updated_at INTEGER NOT NULL
);
INSERT INTO pairwise_remote_peers(rowid,blind_index,ciphertext,generation,updated_at) SELECT rowid,blind_index,ciphertext, generation,CASE rowid WHEN 1 THEN 200 ELSE 100 END FROM pairwise_remote_peers_v17;
DROP TABLE pairwise_remote_peers_v17;
ALTER TABLE profile ADD COLUMN created_at INTEGER NOT NULL DEFAULT 123;
ALTER TABLE local_onion_rotation ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 456;
UPDATE migrations SET applied_at = 789;
DELETE FROM migrations WHERE version=17;
COMMIT;

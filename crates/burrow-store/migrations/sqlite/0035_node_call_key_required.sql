-- Every node credential holds its call key. A credential issued before call
-- keys that was never presented again is deleted; its node joins again with
-- the join token. SQLite cannot add NOT NULL to a column, so the table is
-- rebuilt.
DELETE FROM node_credentials WHERE call_key IS NULL;
CREATE TABLE node_credentials_new (
    node_id      TEXT PRIMARY KEY,
    digest       BLOB NOT NULL,
    pending      BLOB,
    issued_at_ms INTEGER NOT NULL,
    call_key     BLOB NOT NULL
);
INSERT INTO node_credentials_new (node_id, digest, pending, issued_at_ms, call_key)
SELECT node_id, digest, pending, issued_at_ms, call_key FROM node_credentials;
DROP TABLE node_credentials;
ALTER TABLE node_credentials_new RENAME TO node_credentials;

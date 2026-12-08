-- Every node credential holds its call key. A credential issued before call
-- keys that was never presented again is deleted; its node joins again with
-- the join token.
DELETE FROM node_credentials WHERE call_key IS NULL;
ALTER TABLE node_credentials ALTER COLUMN call_key SET NOT NULL;

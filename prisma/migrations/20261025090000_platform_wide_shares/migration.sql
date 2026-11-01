-- Existing recipient-specific grants must never silently become platform-wide grants.
-- Both local databases were checked to contain no shares before this migration.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM document_shares) THEN
    RAISE EXCEPTION 'Recipient-specific shares exist. Archive or explicitly migrate them before enabling platform-wide shares.';
  END IF;
END $$;

ALTER TABLE document_shares DROP CONSTRAINT "document_shares_user_id_fkey";
DROP INDEX "document_shares_document_id_user_id_key";
DROP INDEX "document_shares_user_id_idx";
ALTER TABLE document_shares DROP COLUMN user_id;
CREATE UNIQUE INDEX "document_shares_document_id_key" ON document_shares(document_id);

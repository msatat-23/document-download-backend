BEGIN;
-- Backfill existing accounts without exposing their email addresses in the directory.
ALTER TABLE users ADD COLUMN username VARCHAR(32);
WITH numbered AS (SELECT id, 'member_' || row_number() OVER (ORDER BY created_at, id)::text AS username FROM users)
UPDATE users SET username = numbered.username FROM numbered WHERE users.id = numbered.id;
ALTER TABLE users ALTER COLUMN username SET NOT NULL;
CREATE UNIQUE INDEX users_username_key ON users(username);
CREATE INDEX users_username_prefix_idx ON users(username varchar_pattern_ops);
ALTER TABLE users ADD CONSTRAINT users_username_format_check CHECK (username ~ '^[a-z0-9_]{3,32}$');

-- Legacy platform grants have no recipients: retain history and explicitly revoke access.
INSERT INTO audit_logs(id, actor_id, document_id, action, metadata)
SELECT gen_random_uuid(), d.owner_id, s.document_id, 'SHARE_REVOKED',
 jsonb_build_object('shareId', s.id, 'reason', 'sharing_model_changed', 'audience', 'PLATFORM')
FROM document_shares s JOIN documents d ON d.id = s.document_id WHERE s.revoked_at IS NULL;
UPDATE document_shares SET revoked_at = COALESCE(revoked_at, clock_timestamp()), updated_at = clock_timestamp();
DROP INDEX document_shares_document_id_key;
ALTER TABLE document_shares ADD COLUMN user_id UUID;
ALTER TABLE document_shares ADD CONSTRAINT document_shares_user_id_fkey FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE RESTRICT ON UPDATE CASCADE;
CREATE UNIQUE INDEX document_shares_document_id_user_id_key ON document_shares(document_id, user_id);
CREATE INDEX document_shares_user_id_idx ON document_shares(user_id);
ALTER TABLE document_shares ADD CONSTRAINT document_shares_recipient_required_check CHECK (user_id IS NOT NULL OR revoked_at IS NOT NULL);

ALTER TYPE "AuditAction" ADD VALUE 'PUBLIC_LINK_CREATED';
ALTER TYPE "AuditAction" ADD VALUE 'PUBLIC_LINK_UPDATED';
ALTER TYPE "AuditAction" ADD VALUE 'PUBLIC_LINK_REVOKED';
ALTER TYPE "AuditAction" ADD VALUE 'PUBLIC_LINK_ACCESSED';
ALTER TYPE "AuditAction" ADD VALUE 'PUBLIC_LINK_DOWNLOADED';
CREATE TABLE public_share_links (
 id UUID PRIMARY KEY, document_id UUID NOT NULL REFERENCES documents(id) ON DELETE RESTRICT ON UPDATE CASCADE,
 token_hash CHAR(64) NOT NULL, password_hash VARCHAR(255), expires_at TIMESTAMPTZ(3), revoked_at TIMESTAMPTZ(3),
 max_downloads INTEGER, download_count INTEGER NOT NULL DEFAULT 0,
 created_at TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMPTZ(3) NOT NULL,
 CONSTRAINT public_share_links_max_downloads_check CHECK (max_downloads IS NULL OR max_downloads > 0),
 CONSTRAINT public_share_links_download_count_check CHECK (download_count >= 0),
 CONSTRAINT public_share_links_token_hash_check CHECK (token_hash ~ '^[a-f0-9]{64}$')
);
CREATE UNIQUE INDEX public_share_links_token_hash_key ON public_share_links(token_hash);
CREATE INDEX public_share_links_document_id_created_at_idx ON public_share_links(document_id, created_at);

COMMIT;

-- AlterEnum
ALTER TYPE "AuditAction" ADD VALUE 'DOCUMENT_READ';

-- AlterTable
ALTER TABLE "document_shares" ADD COLUMN     "download_count" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "max_downloads" INTEGER;

ALTER TABLE "document_shares" ADD CONSTRAINT "document_shares_max_downloads_positive_check"
CHECK ("max_downloads" IS NULL OR "max_downloads" > 0);
ALTER TABLE "document_shares" ADD CONSTRAINT "document_shares_download_count_nonnegative_check"
CHECK ("download_count" >= 0);

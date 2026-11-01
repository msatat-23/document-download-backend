-- AlterEnum
ALTER TYPE "AuditAction" ADD VALUE 'OUTGOING_SHARES_LISTED';

-- DropIndex
DROP INDEX "users_username_prefix_idx";

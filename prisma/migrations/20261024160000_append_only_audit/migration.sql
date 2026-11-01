ALTER TYPE "AuditAction" ADD VALUE 'DOCUMENTS_LISTED';
ALTER TYPE "AuditAction" ADD VALUE 'SHARES_LISTED';

-- Statement-level protection also rejects bulk operations and TRUNCATE.
CREATE FUNCTION prevent_audit_log_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only' USING ERRCODE = '55000';
END;
$$;
CREATE TRIGGER audit_logs_append_only
BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_logs
FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_log_mutation();
ALTER TABLE audit_logs ENABLE ALWAYS TRIGGER audit_logs_append_only;

-- Deny-only target pause ledger and durable audit outbox. No worker or automatic replay.
CREATE TABLE emergency_denials (
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  id uuid NOT NULL,
  target_type text NOT NULL CHECK(target_type IN ('space','file','version','directory')),
  space_id uuid NOT NULL,
  file_id uuid,
  version_id uuid,
  directory_id uuid,
  reason text NOT NULL CHECK(length(reason) BETWEEN 3 AND 2000),
  created_by uuid NOT NULL,
  key_hash text NOT NULL CHECK(key_hash ~ '^[a-f0-9]{64}$'),
  payload_hash text NOT NULL CHECK(payload_hash ~ '^[a-f0-9]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  audit_pending boolean NOT NULL DEFAULT true,
  audit_id uuid REFERENCES audit_events(id),
  revoked_at timestamptz,
  revoked_by uuid,
  revoke_reason text,
  revoke_audit_id uuid REFERENCES audit_events(id),
  PRIMARY KEY(tenant_id,id),
  UNIQUE(tenant_id,created_by,key_hash),
  FOREIGN KEY(tenant_id,created_by) REFERENCES memberships(tenant_id,account_id),
  FOREIGN KEY(tenant_id,space_id) REFERENCES spaces(tenant_id,id),
  FOREIGN KEY(tenant_id,file_id) REFERENCES files(tenant_id,id),
  FOREIGN KEY(tenant_id,version_id) REFERENCES file_versions(tenant_id,id),
  FOREIGN KEY(tenant_id,directory_id) REFERENCES directories(tenant_id,id),
  FOREIGN KEY(tenant_id,revoked_by) REFERENCES memberships(tenant_id,account_id),
  CHECK((target_type='space' AND file_id IS NULL AND version_id IS NULL AND directory_id IS NULL)
     OR (target_type='file' AND file_id IS NOT NULL AND version_id IS NULL AND directory_id IS NULL)
     OR (target_type='version' AND file_id IS NOT NULL AND version_id IS NOT NULL AND directory_id IS NULL)
     OR (target_type='directory' AND file_id IS NULL AND version_id IS NULL AND directory_id IS NOT NULL)),
  CHECK((audit_pending AND audit_id IS NULL) OR (NOT audit_pending AND audit_id IS NOT NULL)),
  CHECK((revoked_at IS NULL AND revoked_by IS NULL AND revoke_reason IS NULL AND revoke_audit_id IS NULL)
     OR (revoked_at IS NOT NULL AND revoked_by IS NOT NULL AND length(revoke_reason) BETWEEN 3 AND 2000 AND revoke_audit_id IS NOT NULL AND NOT audit_pending))
);
ALTER TABLE emergency_denials ENABLE ROW LEVEL SECURITY;
ALTER TABLE emergency_denials FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON emergency_denials
  USING(tenant_id::text=current_setting('ekg.tenant_id',true))
  WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true));
CREATE INDEX emergency_denials_active_space ON emergency_denials(tenant_id,space_id) WHERE revoked_at IS NULL AND target_type='space';
CREATE INDEX emergency_denials_active_file ON emergency_denials(tenant_id,file_id) WHERE revoked_at IS NULL AND target_type='file';
CREATE INDEX emergency_denials_active_version ON emergency_denials(tenant_id,version_id) WHERE revoked_at IS NULL AND target_type='version';
CREATE INDEX emergency_denials_active_directory ON emergency_denials(tenant_id,directory_id) WHERE revoked_at IS NULL AND target_type='directory';
CREATE INDEX emergency_denials_current_states ON emergency_denials(tenant_id,created_at DESC,id);
COMMENT ON COLUMN emergency_denials.audit_pending IS 'Durable audit outbox: only an explicitly authenticated current administrator may reconcile; not a daemon/job queue.';
CREATE FUNCTION ekg_guard_emergency_denial() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='DELETE' THEN RAISE EXCEPTION 'EMERGENCY_DENIAL_IMMUTABLE'; END IF;
  IF TG_OP='INSERT' THEN
    IF NOT NEW.audit_pending OR NEW.audit_id IS NOT NULL OR NEW.revoked_at IS NOT NULL THEN
      RAISE EXCEPTION 'EMERGENCY_DENIAL_MUST_START_BLOCKED';
    END IF;
    RETURN NEW;
  END IF;
  IF ROW(NEW.tenant_id,NEW.id,NEW.target_type,NEW.space_id,NEW.file_id,NEW.version_id,NEW.directory_id,NEW.reason,NEW.created_by,NEW.key_hash,NEW.payload_hash,NEW.created_at)
    IS DISTINCT FROM ROW(OLD.tenant_id,OLD.id,OLD.target_type,OLD.space_id,OLD.file_id,OLD.version_id,OLD.directory_id,OLD.reason,OLD.created_by,OLD.key_hash,OLD.payload_hash,OLD.created_at)
    OR OLD.revoked_at IS NOT NULL AND NEW IS DISTINCT FROM OLD
    OR NOT OLD.audit_pending AND (NEW.audit_pending OR NEW.audit_id IS DISTINCT FROM OLD.audit_id)
  THEN RAISE EXCEPTION 'EMERGENCY_DENIAL_IMMUTABLE'; END IF;
  IF OLD.audit_pending AND NOT NEW.audit_pending AND NOT EXISTS(
    SELECT 1 FROM audit_events a WHERE a.id=NEW.audit_id AND a.tenant_id=NEW.tenant_id
      AND a.action='emergency_denial.blocked' AND a.resource_id=NEW.id::text
      AND a.detail->>'payload_hash'=NEW.payload_hash
  ) THEN RAISE EXCEPTION 'EMERGENCY_DENIAL_AUDIT_REQUIRED'; END IF;
  IF NEW.revoked_at IS NOT NULL AND NOT EXISTS(
    SELECT 1 FROM audit_events a WHERE a.id=NEW.revoke_audit_id AND a.tenant_id=NEW.tenant_id
      AND a.actor_id=NEW.revoked_by AND a.action='emergency_denial.revoked' AND a.resource_id=NEW.id::text
      AND a.detail->>'payload_hash'=NEW.payload_hash
  ) THEN RAISE EXCEPTION 'EMERGENCY_DENIAL_AUDIT_REQUIRED'; END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER emergency_denials_guard BEFORE INSERT OR UPDATE OR DELETE ON emergency_denials
  FOR EACH ROW EXECUTE FUNCTION ekg_guard_emergency_denial();

-- Exact trusted Web authorization for real scheduled archive candidates. Existing
-- reference-only schedules are never silently upgraded to write capabilities.
ALTER TABLE automation_schedules ADD COLUMN authorization_proof jsonb;
ALTER TABLE automation_schedules ADD COLUMN authorization_hash text;
ALTER TABLE automation_schedules ADD COLUMN confirmed_session_id uuid;
ALTER TABLE automation_schedules ADD COLUMN confirmed_at timestamptz;
ALTER TABLE automation_schedules ADD CONSTRAINT automation_authorization_shape CHECK(
 (authorization_proof IS NULL AND authorization_hash IS NULL AND confirmed_session_id IS NULL AND confirmed_at IS NULL)
 OR (authorization_proof IS NOT NULL AND authorization_hash ~ '^[a-f0-9]{64}$' AND confirmed_session_id IS NOT NULL AND confirmed_at IS NOT NULL));
ALTER TABLE automation_occurrences ADD COLUMN candidate_ids uuid[] NOT NULL DEFAULT '{}';
ALTER TABLE automation_occurrences ADD COLUMN phase_results jsonb NOT NULL DEFAULT '{}';
CREATE TABLE automation_previews(
 tenant_id uuid NOT NULL,id uuid NOT NULL,actor_id uuid NOT NULL,session_id uuid NOT NULL,
 rule_hash text NOT NULL,authorization_hash text NOT NULL,authorization_proof jsonb NOT NULL,
 expires_at timestamptz NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,actor_id,session_id,rule_hash,authorization_hash));
ALTER TABLE automation_previews ENABLE ROW LEVEL SECURITY;
ALTER TABLE automation_previews FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON automation_previews USING(tenant_id::text=current_setting('ekg.tenant_id',true))WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true));
CREATE FUNCTION ekg_guard_automation_authorization() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF ROW(NEW.authorization_proof,NEW.authorization_hash,NEW.confirmed_session_id,NEW.confirmed_at) IS DISTINCT FROM ROW(OLD.authorization_proof,OLD.authorization_hash,OLD.confirmed_session_id,OLD.confirmed_at)
 THEN RAISE EXCEPTION 'AUTOMATION_AUTHORIZATION_IMMUTABLE';END IF;RETURN NEW;END $$;
CREATE TRIGGER automation_authorization_guard BEFORE UPDATE ON automation_schedules FOR EACH ROW EXECUTE FUNCTION ekg_guard_automation_authorization();
-- Snapshot of delivery recipients is not a continuing metadata-access grant.
COMMENT ON COLUMN alerts.recipient_ids IS 'Delivery snapshot only: readers and mail senders must recheck the current rule role/group membership.';

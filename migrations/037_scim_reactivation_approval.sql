-- A disabled SCIM membership cannot be restored by the provisioning token alone.
CREATE TABLE scim_reactivation_plans(id uuid PRIMARY KEY,tenant_id uuid NOT NULL REFERENCES tenants(id),integration_id uuid NOT NULL,integration_revision integer NOT NULL,resource_id uuid NOT NULL REFERENCES scim_resources(id),external_id text NOT NULL,account_id uuid NOT NULL REFERENCES accounts(id),resource_version integer NOT NULL,roles text[] NOT NULL,approved_by uuid NOT NULL REFERENCES accounts(id),approved_at timestamptz NOT NULL DEFAULT now(),expires_at timestamptz NOT NULL DEFAULT now()+interval '10 minutes',consumed_at timestamptz,FOREIGN KEY(tenant_id,integration_id) REFERENCES scim_integrations(tenant_id,id));
ALTER TABLE scim_reactivation_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE scim_reactivation_plans FORCE ROW LEVEL SECURITY;
CREATE POLICY reactivation_tenant ON scim_reactivation_plans USING(tenant_id::text=current_setting('ekg.tenant_id',true)) WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true));
CREATE FUNCTION ekg_scim_approval_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_TABLE_NAME='scim_governance_plans' THEN
  IF to_jsonb(NEW)-ARRAY['state','approved_at','consumed_at'] IS DISTINCT FROM to_jsonb(OLD)-ARRAY['state','approved_at','consumed_at'] THEN RAISE EXCEPTION 'SCIM_APPROVAL_IMMUTABLE';END IF;
  IF NOT((OLD.state='planned' AND NEW.state='approved' AND OLD.approved_at IS NULL AND NEW.approved_at IS NOT NULL AND NEW.consumed_at IS NULL) OR (OLD.state='approved' AND NEW.state='consumed' AND NEW.approved_at=OLD.approved_at AND OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL))THEN RAISE EXCEPTION 'SCIM_APPROVAL_STATE_INVALID';END IF;
 ELSE
  IF to_jsonb(NEW)-'consumed_at' IS DISTINCT FROM to_jsonb(OLD)-'consumed_at' OR OLD.consumed_at IS NOT NULL OR NEW.consumed_at IS NULL THEN RAISE EXCEPTION 'SCIM_APPROVAL_IMMUTABLE';END IF;
 END IF;RETURN NEW;END $$;
CREATE TRIGGER scim_governance_immutable BEFORE UPDATE ON scim_governance_plans FOR EACH ROW EXECUTE FUNCTION ekg_scim_approval_immutable();
CREATE TRIGGER scim_reactivation_immutable BEFORE UPDATE ON scim_reactivation_plans FOR EACH ROW EXECUTE FUNCTION ekg_scim_approval_immutable();

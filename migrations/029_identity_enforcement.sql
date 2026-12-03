-- Bind every enterprise credential to its verified authentication provenance.
ALTER TABLE sessions ADD COLUMN source_provider_id uuid REFERENCES enterprise_identity_providers(id);
ALTER TABLE sessions ADD COLUMN source_provider_revision integer;
ALTER TABLE sessions ADD COLUMN source_tenant_id uuid REFERENCES tenants(id);
ALTER TABLE sessions ADD COLUMN breakglass_id uuid;
ALTER TABLE grant_bindings ADD COLUMN source_provider_id uuid REFERENCES enterprise_identity_providers(id);
ALTER TABLE grant_bindings ADD COLUMN source_provider_revision integer;
ALTER TABLE grant_bindings ADD COLUMN source_tenant_id uuid REFERENCES tenants(id);
ALTER TABLE grant_bindings ADD COLUMN breakglass_id uuid;
ALTER TABLE mfa_challenges ADD COLUMN source_provider_id uuid REFERENCES enterprise_identity_providers(id);
ALTER TABLE mfa_challenges ADD COLUMN source_provider_revision integer;
ALTER TABLE mfa_challenges ADD COLUMN source_tenant_id uuid REFERENCES tenants(id);
ALTER TABLE mfa_challenges ADD COLUMN auth_methods text[] NOT NULL DEFAULT '{pwd}';
CREATE TABLE tenant_identity_policies(tenant_id uuid PRIMARY KEY REFERENCES tenants(id),sso_required boolean NOT NULL DEFAULT false,revision integer NOT NULL DEFAULT 1,updated_by uuid NOT NULL REFERENCES accounts(id),updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE identity_breakglass_requests(id uuid PRIMARY KEY,tenant_id uuid NOT NULL REFERENCES tenants(id),account_id uuid NOT NULL REFERENCES accounts(id),purpose text NOT NULL CHECK(length(purpose) BETWEEN 8 AND 1000),requested_by uuid NOT NULL REFERENCES accounts(id),approved_by uuid REFERENCES accounts(id),created_at timestamptz NOT NULL DEFAULT now(),expires_at timestamptz NOT NULL,approved_at timestamptz,revoked_at timestamptz,CHECK(approved_by IS NULL OR approved_by<>requested_by),CHECK(expires_at>created_at AND expires_at<=created_at+interval '1 hour'));
CREATE TABLE scim_governance_plans(id uuid PRIMARY KEY,tenant_id uuid NOT NULL REFERENCES tenants(id),integration_id uuid NOT NULL,integration_revision integer NOT NULL,group_id uuid NOT NULL,actor_id uuid NOT NULL REFERENCES accounts(id),before_account_ids uuid[] NOT NULL,after_account_ids uuid[] NOT NULL,snapshot jsonb NOT NULL,snapshot_digest text NOT NULL,state text NOT NULL DEFAULT 'planned' CHECK(state IN('planned','approved','consumed')),expires_at timestamptz NOT NULL,approved_at timestamptz,consumed_at timestamptz,external_group_id text NOT NULL,operation text NOT NULL CHECK(operation IN('create','replace','delete')),display_name text NOT NULL,resource_id uuid NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),FOREIGN KEY(tenant_id,integration_id) REFERENCES scim_integrations(tenant_id,id),FOREIGN KEY(tenant_id,group_id) REFERENCES groups(tenant_id,id));
DO $$ DECLARE t text; BEGIN FOREACH t IN ARRAY ARRAY['tenant_identity_policies','identity_breakglass_requests','scim_governance_plans'] LOOP EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',t);EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',t);EXECUTE format('CREATE POLICY identity_enforcement_tenant ON %I USING(tenant_id::text=current_setting(''ekg.tenant_id'',true)) WITH CHECK(tenant_id::text=current_setting(''ekg.tenant_id'',true))',t);END LOOP;END $$;

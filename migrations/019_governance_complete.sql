-- Governed rule changes never rewrite historical versions or released pointers.
ALTER TABLE tags ADD COLUMN state text NOT NULL DEFAULT 'active' CHECK(state IN('active','closed'));
ALTER TABLE tag_dimensions ADD COLUMN state text NOT NULL DEFAULT 'active' CHECK(state IN('active','closed'));
ALTER TABLE groups ADD COLUMN revision integer NOT NULL DEFAULT 1;
CREATE TABLE rule_impact_plans(
 id uuid PRIMARY KEY,tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,actor_id uuid NOT NULL,
 target_type text NOT NULL CHECK(target_type IN('tag','dimension','group','space')),target_id uuid NOT NULL,
 change jsonb NOT NULL,reason text NOT NULL,snapshot jsonb NOT NULL,snapshot_digest text NOT NULL,
 state text NOT NULL DEFAULT 'planned' CHECK(state IN('planned','applied')),result jsonb,
 expires_at timestamptz NOT NULL,created_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE rule_revisions(
 id uuid PRIMARY KEY,tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,plan_id uuid NOT NULL,
 target_type text NOT NULL,target_id uuid NOT NULL,revision integer NOT NULL,actor_id uuid NOT NULL,
 before_rule jsonb NOT NULL,after_rule jsonb NOT NULL,before_digest text NOT NULL,after_digest text NOT NULL,
 impact_digest text NOT NULL,impact_manifest jsonb NOT NULL,authz_epoch bigint NOT NULL,created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,target_type,target_id,revision));
CREATE TABLE rollback_plans(
 id uuid PRIMARY KEY,tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,actor_id uuid NOT NULL,file_id uuid NOT NULL,
 source_version_id uuid NOT NULL,base_version_id uuid NOT NULL,reason text NOT NULL,
 snapshot jsonb NOT NULL,snapshot_digest text NOT NULL,candidate_key text NOT NULL,
 state text NOT NULL DEFAULT 'planned' CHECK(state IN('planned','preparing','candidate_ready','needs_attention')),result jsonb,error_code text,
 expires_at timestamptz NOT NULL,created_at timestamptz NOT NULL DEFAULT clock_timestamp(),updated_at timestamptz NOT NULL DEFAULT clock_timestamp());
DO $$ DECLARE t text;BEGIN FOREACH t IN ARRAY ARRAY['rule_impact_plans','rule_revisions','rollback_plans'] LOOP
 EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',t);EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',t);
 EXECUTE format('CREATE POLICY tenant_scope ON %I USING(tenant_id::text=current_setting(''ekg.tenant_id'',true)) WITH CHECK(tenant_id::text=current_setting(''ekg.tenant_id'',true))',t);
 END LOOP;END $$;
CREATE TRIGGER rule_revisions_no_mutation BEFORE UPDATE OR DELETE ON rule_revisions FOR EACH ROW EXECUTE FUNCTION ekg_audit_append_only();
CREATE TRIGGER rule_revisions_no_truncate BEFORE TRUNCATE ON rule_revisions FOR EACH STATEMENT EXECUTE FUNCTION ekg_audit_append_only();
CREATE INDEX rule_impact_owner ON rule_impact_plans(tenant_id,actor_id,created_at DESC);
CREATE INDEX rollback_plan_owner ON rollback_plans(tenant_id,actor_id,created_at DESC);

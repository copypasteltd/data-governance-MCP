-- Product PG records only. Optional capabilities are absent/disabled by default.
CREATE TABLE automation_schedules(
 tenant_id uuid NOT NULL REFERENCES tenants(id),id uuid NOT NULL,actor_id uuid NOT NULL,target_space_id uuid NOT NULL,
 spec jsonb NOT NULL,refs jsonb NOT NULL,rule_hash text NOT NULL CHECK(rule_hash ~ '^[a-f0-9]{64}$'),revision integer NOT NULL DEFAULT 1,
 state text NOT NULL DEFAULT 'active' CHECK(state IN('active','paused','cancelled','exhausted','blocked')),
 next_run_at timestamptz,expires_at timestamptz NOT NULL,occurrences integer NOT NULL DEFAULT 0,created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,actor_id) REFERENCES memberships(tenant_id,account_id),FOREIGN KEY(tenant_id,target_space_id) REFERENCES spaces(tenant_id,id));
CREATE INDEX automation_due ON automation_schedules(tenant_id,next_run_at) WHERE state='active';
CREATE TABLE automation_occurrences(
 tenant_id uuid NOT NULL,schedule_id uuid NOT NULL,occurrence_key text NOT NULL,phase text NOT NULL DEFAULT 'archive',id uuid NOT NULL,
 job_id uuid,result_id uuid,state text NOT NULL DEFAULT 'queued' CHECK(state IN('queued','running','completed','blocked','cancelled')),
 error_code text,rule_hash text NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,schedule_id,occurrence_key,phase),UNIQUE(tenant_id,id),FOREIGN KEY(tenant_id,schedule_id) REFERENCES automation_schedules(tenant_id,id));
CREATE TABLE automation_archives(
 tenant_id uuid NOT NULL,id uuid NOT NULL,actor_id uuid NOT NULL,space_id uuid NOT NULL,schedule_id uuid NOT NULL,occurrence_id uuid NOT NULL,
 refs jsonb NOT NULL,rule_hash text NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,occurrence_id),
 FOREIGN KEY(tenant_id,space_id) REFERENCES spaces(tenant_id,id),FOREIGN KEY(tenant_id,schedule_id) REFERENCES automation_schedules(tenant_id,id));
CREATE TABLE alert_rules(
 tenant_id uuid NOT NULL,id uuid NOT NULL,created_by uuid NOT NULL,rule jsonb NOT NULL,revision integer NOT NULL DEFAULT 1,
 enabled boolean NOT NULL DEFAULT true,created_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,created_by) REFERENCES memberships(tenant_id,account_id));
CREATE TABLE alerts(
 tenant_id uuid NOT NULL,id uuid NOT NULL,rule_id uuid NOT NULL,rule_revision integer NOT NULL,window_key bigint NOT NULL,
 metric text NOT NULL,value bigint NOT NULL,threshold bigint NOT NULL,state text NOT NULL DEFAULT 'open' CHECK(state IN('open','acknowledged','resolved','false_positive')),
 recipient_ids uuid[] NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,rule_id,rule_revision,window_key),FOREIGN KEY(tenant_id,rule_id) REFERENCES alert_rules(tenant_id,id));
CREATE TABLE mcp_contribution_plans(
 tenant_id uuid NOT NULL,plan_id uuid NOT NULL,subject_id uuid NOT NULL,client_id text NOT NULL,grant_id text NOT NULL,
 plan_hash text NOT NULL,plan_revision integer NOT NULL,target_space_id uuid NOT NULL,expires_at timestamptz NOT NULL,
 confirmed_at timestamptz,confirmed_session_id uuid,confirmation_hash text,created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,plan_id),FOREIGN KEY(tenant_id,plan_id) REFERENCES ingest_plans(tenant_id,id),FOREIGN KEY(tenant_id,subject_id) REFERENCES memberships(tenant_id,account_id));
DO $$ DECLARE t text; BEGIN FOREACH t IN ARRAY ARRAY['automation_schedules','automation_occurrences','automation_archives','alert_rules','alerts','mcp_contribution_plans'] LOOP
 EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',t);EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',t);
 EXECUTE format('CREATE POLICY tenant_isolation ON %I USING(tenant_id::text=current_setting(''ekg.tenant_id'',true)) WITH CHECK(tenant_id::text=current_setting(''ekg.tenant_id'',true))',t);
END LOOP; END $$;
CREATE FUNCTION ekg_automation_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_TABLE_NAME='automation_archives' THEN RAISE EXCEPTION 'ARCHIVE_IMMUTABLE'; END IF;
 IF TG_TABLE_NAME='automation_schedules' THEN
  IF ROW(NEW.tenant_id,NEW.id,NEW.actor_id,NEW.target_space_id,NEW.spec,NEW.refs,NEW.rule_hash,NEW.revision,NEW.expires_at) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.id,OLD.actor_id,OLD.target_space_id,OLD.spec,OLD.refs,OLD.rule_hash,OLD.revision,OLD.expires_at) THEN RAISE EXCEPTION 'SCHEDULE_RULE_IMMUTABLE'; END IF;
 ELSIF TG_TABLE_NAME='mcp_contribution_plans' THEN
  IF ROW(NEW.tenant_id,NEW.plan_id,NEW.subject_id,NEW.client_id,NEW.grant_id,NEW.plan_hash,NEW.plan_revision,NEW.target_space_id,NEW.expires_at) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.plan_id,OLD.subject_id,OLD.client_id,OLD.grant_id,OLD.plan_hash,OLD.plan_revision,OLD.target_space_id,OLD.expires_at) THEN RAISE EXCEPTION 'CONTRIBUTION_BINDING_IMMUTABLE'; END IF;
 END IF;
 RETURN NEW; END $$;
CREATE TRIGGER automation_schedule_rule_guard BEFORE UPDATE ON automation_schedules FOR EACH ROW EXECUTE FUNCTION ekg_automation_immutable();
CREATE TRIGGER automation_archive_guard BEFORE UPDATE OR DELETE ON automation_archives FOR EACH ROW EXECUTE FUNCTION ekg_automation_immutable();
CREATE TRIGGER contribution_binding_guard BEFORE UPDATE ON mcp_contribution_plans FOR EACH ROW EXECUTE FUNCTION ekg_automation_immutable();
COMMENT ON TABLE automation_archives IS 'Immutable reference manifest archive, never automatic enterprise review/release or provider cold-storage proof.';

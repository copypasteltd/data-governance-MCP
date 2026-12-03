-- Effective membership intervals retain stable identities without altering current PDP lookup.
CREATE TABLE group_membership_history(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 group_id uuid NOT NULL,account_id uuid NOT NULL,version integer NOT NULL CHECK(version>0),
 valid_from timestamptz NOT NULL,valid_until timestamptz,recorded_by uuid,legacy_baseline boolean NOT NULL DEFAULT false,
 CHECK(valid_until IS NULL OR valid_until>=valid_from),UNIQUE(tenant_id,group_id,account_id,version));
CREATE UNIQUE INDEX group_membership_one_open_interval ON group_membership_history(tenant_id,group_id,account_id) WHERE valid_until IS NULL;
INSERT INTO group_membership_history(tenant_id,group_id,account_id,version,valid_from,legacy_baseline) SELECT tenant_id,group_id,account_id,1,now(),true FROM group_members;
ALTER TABLE group_membership_history ENABLE ROW LEVEL SECURITY;ALTER TABLE group_membership_history FORCE ROW LEVEL SECURITY;
CREATE POLICY history_scope ON group_membership_history USING(tenant_id::text=current_setting('ekg.tenant_id',true))WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true));
CREATE FUNCTION ekg_record_group_interval() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$
DECLARE t uuid;g uuid;a uuid;principal uuid;at_time timestamptz:=clock_timestamp();
BEGIN
 IF TG_OP='DELETE' THEN t:=OLD.tenant_id;g:=OLD.group_id;a:=OLD.account_id;ELSE t:=NEW.tenant_id;g:=NEW.group_id;a:=NEW.account_id;END IF;
 IF session_user<>(SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid=TG_RELID) AND t::text<>coalesce(current_setting('ekg.tenant_id',true),'') THEN RAISE EXCEPTION 'GROUP_HISTORY_SCOPE_REQUIRED' USING ERRCODE='42501';END IF;
 principal:=nullif(current_setting('ekg.account_id',true),'')::uuid;
 PERFORM pg_advisory_xact_lock(hashtextextended(t::text||g::text||a::text,0));
 IF TG_OP='INSERT' THEN INSERT INTO group_membership_history(tenant_id,group_id,account_id,version,valid_from,recorded_by) SELECT t,g,a,coalesce(max(version),0)+1,at_time,principal FROM group_membership_history WHERE tenant_id=t AND group_id=g AND account_id=a;RETURN NEW;
 ELSE UPDATE group_membership_history SET valid_until=greatest(at_time,valid_from) WHERE tenant_id=t AND group_id=g AND account_id=a AND valid_until IS NULL;RETURN OLD;END IF;
END $$;
REVOKE ALL ON FUNCTION ekg_record_group_interval() FROM PUBLIC;
CREATE TRIGGER group_interval_added AFTER INSERT ON group_members FOR EACH ROW EXECUTE FUNCTION ekg_record_group_interval();
CREATE TRIGGER group_interval_removed AFTER DELETE ON group_members FOR EACH ROW EXECUTE FUNCTION ekg_record_group_interval();
ALTER TABLE access_requests ADD COLUMN assigned_reviewer_id uuid REFERENCES accounts(id);
CREATE INDEX access_requests_assigned_review ON access_requests(tenant_id,assigned_reviewer_id,state);

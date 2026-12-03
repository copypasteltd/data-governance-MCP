-- A version's creation age is never deletion-retention evidence.
ALTER TABLE file_versions ADD COLUMN retention_decided_at timestamptz;
UPDATE file_versions v SET retention_decided_at=e.decided FROM(SELECT v0.tenant_id,v0.id,max(e.at) decided FROM file_versions v0 CROSS JOIN LATERAL(SELECT r.created_at at FROM review_decisions r WHERE r.tenant_id=v0.tenant_id AND r.candidate_id=v0.id AND r.decision='reject' UNION ALL SELECT a.occurred_at FROM audit_events a WHERE a.tenant_id=v0.tenant_id AND a.resource_id=v0.id::text AND a.action IN('review.reject','version.revoke','file.version.revoke') UNION ALL SELECT a.occurred_at FROM audit_events a WHERE a.tenant_id=v0.tenant_id AND a.resource_id=v0.file_id::text AND a.action='file.trash')e WHERE v0.state IN('rejected','revoked') GROUP BY v0.tenant_id,v0.id)e WHERE v.tenant_id=e.tenant_id AND v.id=e.id;
CREATE FUNCTION ekg_storage_retention_clock() RETURNS trigger LANGUAGE plpgsql SET search_path=public,pg_temp AS $$
BEGIN
 IF TG_OP='INSERT' THEN NEW.retention_decided_at=NULL;RETURN NEW;END IF;
 IF NEW.state IS DISTINCT FROM OLD.state AND NEW.state IN('rejected','revoked') THEN NEW.retention_decided_at=clock_timestamp();
 ELSIF session_user IS DISTINCT FROM pg_get_userbyid((SELECT relowner FROM pg_class WHERE oid=TG_RELID)) THEN NEW.retention_decided_at=OLD.retention_decided_at;END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER storage_retention_clock BEFORE INSERT OR UPDATE ON file_versions FOR EACH ROW EXECUTE FUNCTION ekg_storage_retention_clock();
COMMENT ON COLUMN file_versions.retention_decided_at IS 'Actual terminal state decision time, or backfilled exact reject/revoke/trash audit evidence. NULL means evidence missing; creation time is never substituted.';

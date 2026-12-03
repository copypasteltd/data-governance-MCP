ALTER TABLE tenants ADD COLUMN enhancement_last_dispatched_at timestamptz NOT NULL DEFAULT 'epoch';
CREATE FUNCTION ekg_enhancement_tenants(p_limit integer) RETURNS TABLE(tenant_id uuid,archive_enabled boolean,alerts_enabled boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$
BEGIN
 IF p_limit<1 OR p_limit>20 THEN RAISE EXCEPTION 'ENHANCEMENT_SCHEDULER_LIMIT';END IF;
 RETURN QUERY WITH selected AS (SELECT t.id FROM tenants t WHERE t.state='active' AND (t.settings->>'scheduled_archive_enabled'='true' OR t.settings->>'alerts_enabled'='true') ORDER BY t.enhancement_last_dispatched_at,t.id LIMIT p_limit FOR UPDATE SKIP LOCKED),updated AS (UPDATE tenants t SET enhancement_last_dispatched_at=clock_timestamp() FROM selected s WHERE t.id=s.id RETURNING t.id,t.settings) SELECT u.id,coalesce(u.settings->>'scheduled_archive_enabled'='true',false),coalesce(u.settings->>'alerts_enabled'='true',false) FROM updated u;
END $$;
REVOKE ALL ON FUNCTION ekg_enhancement_tenants(integer) FROM PUBLIC;

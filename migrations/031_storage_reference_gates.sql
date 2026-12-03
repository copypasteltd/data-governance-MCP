-- Shared reference-writer barrier and exact object tombstones. No cloud call runs in SQL.
ALTER TABLE storage_deletion_manifests ADD COLUMN affected_version_ids uuid[] NOT NULL DEFAULT '{}';
ALTER TABLE storage_deletion_manifests ADD COLUMN namespace_id text;
ALTER TABLE storage_deletion_manifests ADD COLUMN config_revision integer;
ALTER TABLE storage_deletion_manifests ADD COLUMN binding_revision integer;
ALTER TABLE storage_deletion_manifests ADD COLUMN dispatch_started_at timestamptz;
ALTER TABLE storage_deletion_manifests ADD COLUMN dispatch_token uuid;
CREATE UNIQUE INDEX storage_one_live_deletion ON storage_deletion_manifests(tenant_id,managed_object_id) WHERE state IN('purging','unknown','done');
CREATE TABLE storage_reference_writers(table_name text PRIMARY KEY,revision integer NOT NULL CHECK(revision=1));
CREATE FUNCTION ekg_storage_json_uuids(p jsonb) RETURNS uuid[] LANGUAGE sql IMMUTABLE SET search_path=public,pg_temp AS $$
 WITH RECURSIVE nodes(v) AS(SELECT p UNION ALL SELECT child.v FROM nodes n CROSS JOIN LATERAL(SELECT value v FROM jsonb_array_elements(CASE WHEN jsonb_typeof(n.v)='array' THEN n.v ELSE '[]'::jsonb END) UNION ALL SELECT value v FROM jsonb_each(CASE WHEN jsonb_typeof(n.v)='object' THEN n.v ELSE '{}'::jsonb END))child)
 SELECT coalesce(array_agg(DISTINCT (v#>>'{}')::uuid),'{}'::uuid[]) FROM nodes WHERE jsonb_typeof(v)='string' AND v#>>'{}' ~ '^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$'
$$;
CREATE FUNCTION ekg_storage_reference_gate() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$
DECLARE doc jsonb; ids uuid[]; tenant uuid; v record; BEGIN
 doc=to_jsonb(NEW);tenant=(doc->>'tenant_id')::uuid;
 IF tenant IS NULL THEN RETURN NEW;END IF;
 IF current_setting('ekg.tenant_id',true) IS DISTINCT FROM tenant::text THEN IF session_user=pg_get_userbyid((SELECT relowner FROM pg_class WHERE oid=TG_RELID)) THEN RETURN NEW;END IF;RAISE EXCEPTION 'STORAGE_REFERENCE_SCOPE';END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('storage-reference:'||tenant::text,0));
 IF octet_length(doc::text)>4194304 THEN RAISE EXCEPTION 'STORAGE_REFERENCE_GRAPH_LIMIT';END IF;
 ids=ekg_storage_json_uuids(doc);
 IF TG_TABLE_NAME='file_versions' THEN ids=array_remove(ids,NEW.id);END IF;
 FOR v IN SELECT id,storage_state FROM file_versions WHERE tenant_id=tenant AND id=ANY(ids) ORDER BY id FOR SHARE LOOP IF v.storage_state IN('purging','purged') THEN RAISE EXCEPTION 'STORAGE_REFERENCE_PURGING';END IF;END LOOP;
 PERFORM id FROM files WHERE tenant_id=tenant AND id=ANY(ids) ORDER BY id FOR SHARE;
 IF TG_TABLE_NAME='file_versions' AND TG_OP='UPDATE' AND OLD.storage_state IN('purging','purged') THEN
  IF NEW.storage_state NOT IN('purging','purged') OR NEW.locator IS DISTINCT FROM OLD.locator OR NEW.sha256 IS DISTINCT FROM OLD.sha256 THEN RAISE EXCEPTION 'STORAGE_REFERENCE_PURGING';END IF;
 END IF;
 -- Exact key tombstones survive purged version metadata. No new alias/copy/reference may reintroduce it.
 IF TG_TABLE_NAME NOT IN('file_versions','managed_objects') AND EXISTS(SELECT 1 FROM storage_deletion_manifests d WHERE d.tenant_id=tenant AND d.state IN('purging','unknown','done') AND strpos(doc::text,to_jsonb(d.key)::text)>0 AND strpos(doc::text,to_jsonb(d.connection_id::text)::text)>0) THEN RAISE EXCEPTION 'STORAGE_REFERENCE_PURGING';END IF;
 IF TG_TABLE_NAME='file_versions' AND (TG_OP='INSERT' OR NEW.locator IS DISTINCT FROM OLD.locator OR NEW.source IS DISTINCT FROM OLD.source) AND EXISTS(SELECT 1 FROM storage_deletion_manifests d WHERE d.tenant_id=tenant AND d.state IN('purging','unknown','done') AND strpos(doc::text,to_jsonb(d.key)::text)>0 AND strpos(doc::text,to_jsonb(d.connection_id::text)::text)>0) THEN RAISE EXCEPTION 'STORAGE_REFERENCE_PURGING';END IF;
 RETURN NEW;
END $$;
CREATE FUNCTION ekg_storage_install_reference_gates() RETURNS void LANGUAGE plpgsql SET search_path=public,pg_temp AS $$ DECLARE t text; BEGIN FOREACH t IN ARRAY ARRAY['files','file_versions','knowledge_entries','source_edges','retention_holds','downloads','download_batches','access_requests','access_grants','access_invitations','organization_plans','tagging_plans','rollback_plans','declassifications','automation_schedules','automation_archives','processing_history','processing_embeddings','review_decisions','ingest_plans','uploads','collections','jobs','storage_objects','storage_runs','managed_objects','spaces','directories','tags','tag_dimensions','processing_candidate_plans','processing_knowledge_embeddings','scim_governance_plans','operation_recovery','notification_mail_outbox','automation_occurrences','rollback_reconciliations','task_handoff_events','automation_previews','storage_restore_requests','storage_upload_manifests'] LOOP
 IF to_regclass('public.'||t) IS NULL THEN CONTINUE;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass('public.'||t) AND tgname='storage_reference_gate') THEN EXECUTE format('CREATE TRIGGER storage_reference_gate BEFORE INSERT OR UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION ekg_storage_reference_gate()',t);END IF;INSERT INTO storage_reference_writers VALUES(t,1) ON CONFLICT DO NOTHING;
 END LOOP;END $$;
REVOKE ALL ON FUNCTION ekg_storage_install_reference_gates() FROM PUBLIC;
SELECT ekg_storage_install_reference_gates();
REVOKE ALL ON storage_reference_writers FROM PUBLIC;
-- Metadata-only cross-owner scan. The caller must already hold the exclusive admission barrier.
CREATE FUNCTION ekg_storage_reference_scan(p_tenant uuid,p_versions uuid[],p_object uuid,p_key text,p_connection uuid) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$
DECLARE t text; rowdoc jsonb; scan jsonb='{}'; count_hits integer; ids uuid[]; scope_ids uuid[]; nodes integer=0; r record; BEGIN
 IF current_setting('ekg.tenant_id',true) IS DISTINCT FROM p_tenant::text OR NOT EXISTS(SELECT 1 FROM memberships m JOIN accounts a ON a.id=m.account_id JOIN tenants te ON te.id=m.tenant_id WHERE m.tenant_id=p_tenant AND m.account_id::text=current_setting('ekg.account_id',true) AND m.state='active' AND te.state='active' AND NOT a.disabled AND 'tenant_admin'=ANY(m.roles)) THEN RAISE EXCEPTION 'STORAGE_REFERENCE_SCOPE';END IF;
 SELECT coalesce(array_agg(DISTINCT x),'{}') INTO scope_ids FROM (SELECT unnest(p_versions) x UNION SELECT file_id FROM file_versions WHERE tenant_id=p_tenant AND id=ANY(p_versions) UNION SELECT space_id FROM file_versions WHERE tenant_id=p_tenant AND id=ANY(p_versions) UNION SELECT unnest(tag_ids) FROM file_versions WHERE tenant_id=p_tenant AND id=ANY(p_versions)) q;
 FOREACH t IN ARRAY ARRAY['files','file_versions','knowledge_entries','source_edges','retention_holds','downloads','download_batches','access_requests','access_grants','access_invitations','organization_plans','tagging_plans','rollback_plans','declassifications','automation_schedules','automation_archives','processing_history','processing_embeddings','review_decisions','ingest_plans','uploads','collections','jobs','storage_objects','storage_runs','managed_objects','spaces','directories','tags','tag_dimensions','processing_candidate_plans','processing_knowledge_embeddings','scim_governance_plans','operation_recovery','notification_mail_outbox','automation_occurrences','rollback_reconciliations','task_handoff_events','automation_previews','storage_restore_requests','storage_upload_manifests'] LOOP
  IF NOT EXISTS(SELECT 1 FROM storage_reference_writers w JOIN pg_trigger tr ON tr.tgrelid=to_regclass('public.'||w.table_name) AND tr.tgname='storage_reference_gate' AND tr.tgenabled='O' WHERE w.table_name=t AND w.revision=1) THEN RETURN jsonb_build_object('unknown','STORAGE_REFERENCE_SCHEMA_INCOMPLETE');END IF;
  count_hits=0;
  FOR r IN EXECUTE format('SELECT to_jsonb(q) doc FROM %I q WHERE tenant_id=$1 LIMIT 10001',t) USING p_tenant LOOP
   nodes=nodes+1;IF nodes>10000 OR octet_length(r.doc::text)>4194304 THEN RETURN jsonb_build_object('unknown','STORAGE_REFERENCE_GRAPH_LIMIT');END IF;rowdoc=r.doc;
   IF t='files' THEN IF rowdoc->>'released_version_id'=ANY(SELECT x::text FROM unnest(p_versions)x) THEN count_hits=count_hits+1;END IF;CONTINUE;END IF;
   IF t='file_versions' AND rowdoc->>'id'=ANY(SELECT x::text FROM unnest(p_versions)x) THEN CONTINUE;END IF;
   IF t='managed_objects' AND rowdoc->>'id'=p_object::text THEN CONTINUE;END IF;
   IF t='retention_holds' AND rowdoc->>'released_at' IS NOT NULL THEN CONTINUE;END IF;
   IF t='downloads' AND rowdoc->>'state' IN('completed','failed','cancelled') THEN CONTINUE;END IF;
   IF t='download_batches' AND (rowdoc->>'expires_at')::timestamptz<=clock_timestamp() THEN CONTINUE;END IF;
   IF t='access_grants' AND (rowdoc->>'revoked_at' IS NOT NULL OR (rowdoc->>'expires_at')::timestamptz<=clock_timestamp()) THEN CONTINUE;END IF;
   IF t='access_requests' AND rowdoc->>'state' NOT IN('pending_review','approved') THEN CONTINUE;END IF;
   IF t='access_invitations' AND (rowdoc->>'revoked_at' IS NOT NULL OR (rowdoc->>'expires_at')::timestamptz<=clock_timestamp()) THEN CONTINUE;END IF;
   IF t IN('organization_plans','tagging_plans','rollback_plans','ingest_plans','uploads') AND (rowdoc->>'expires_at')::timestamptz<=clock_timestamp() THEN CONTINUE;END IF;
   IF t='jobs' AND rowdoc->>'state' IN('succeeded','completed','failed','cancelled') THEN CONTINUE;END IF;
   IF t='processing_history' AND (rowdoc->>'expires_at')::timestamptz<=clock_timestamp() THEN CONTINUE;END IF;
   IF t='storage_runs' AND rowdoc->>'state' IN('completed','committed','failed','cancelled') THEN CONTINUE;END IF;
   -- Null/malformed reference containers are never evidence of no references.
   IF t IN('processing_history','automation_schedules','automation_archives') AND jsonb_typeof(rowdoc->'refs') IS DISTINCT FROM 'array' THEN RETURN jsonb_build_object('unknown','STORAGE_REFERENCE_GRAPH_INVALID');END IF;
   ids=ekg_storage_json_uuids(rowdoc);
   IF ids&&(CASE WHEN t='retention_holds' THEN scope_ids ELSE p_versions END) OR strpos(rowdoc::text,to_jsonb(p_key)::text)>0 AND strpos(rowdoc::text,to_jsonb(p_connection::text)::text)>0 THEN count_hits=count_hits+1;END IF;
  END LOOP;
  scan=scan||jsonb_build_object(t,count_hits);
 END LOOP;
 RETURN jsonb_build_object('counts',scan,'scanned',nodes,'barrier_revision',1);
END $$;
REVOKE ALL ON FUNCTION ekg_storage_reference_scan(uuid,uuid[],uuid,text,uuid) FROM PUBLIC;
-- Existing runtime roles receive only the metadata scanner, never unscoped row access.
DO $$ DECLARE r record; BEGIN FOR r IN SELECT grantee FROM information_schema.role_table_grants WHERE table_schema='public' AND table_name='managed_objects' AND privilege_type='SELECT' AND grantee NOT IN('PUBLIC',current_user) LOOP EXECUTE format('GRANT EXECUTE ON FUNCTION ekg_storage_reference_scan(uuid,uuid[],uuid,text,uuid) TO %I',r.grantee);END LOOP;END $$;

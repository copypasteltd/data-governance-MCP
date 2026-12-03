-- Forward-only actual versionDTO metadata compatibility; all identity and reference guards remain.
CREATE OR REPLACE FUNCTION ekg_storage_reference_scan(p_tenant uuid,p_versions uuid[],p_object uuid,p_key text,p_connection uuid) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$
DECLARE t text; rowdoc jsonb; scan jsonb='{}'; count_hits integer; ids uuid[]; scope_ids uuid[]; nodes integer=0; r record; BEGIN
 IF current_setting('ekg.tenant_id',true) IS DISTINCT FROM p_tenant::text OR NOT EXISTS(SELECT 1 FROM memberships m JOIN accounts a ON a.id=m.account_id JOIN tenants te ON te.id=m.tenant_id WHERE m.tenant_id=p_tenant AND m.account_id::text=current_setting('ekg.account_id',true) AND m.state='active' AND te.state='active' AND NOT a.disabled AND 'tenant_admin'=ANY(m.roles)) THEN RAISE EXCEPTION 'STORAGE_REFERENCE_SCOPE';END IF;
 SELECT coalesce(array_agg(DISTINCT x),'{}') INTO scope_ids FROM (SELECT unnest(p_versions) x UNION SELECT file_id FROM file_versions WHERE tenant_id=p_tenant AND id=ANY(p_versions) UNION SELECT space_id FROM file_versions WHERE tenant_id=p_tenant AND id=ANY(p_versions) UNION SELECT unnest(tag_ids) FROM file_versions WHERE tenant_id=p_tenant AND id=ANY(p_versions)) q;
 WITH RECURSIVE ancestors(id,depth) AS(SELECT f.directory_id,0 FROM files f JOIN file_versions v ON v.tenant_id=f.tenant_id AND v.file_id=f.id WHERE v.tenant_id=p_tenant AND v.id=ANY(p_versions) AND f.directory_id IS NOT NULL UNION ALL SELECT d.parent_id,a.depth+1 FROM ancestors a JOIN directories d ON d.tenant_id=p_tenant AND d.id=a.id WHERE d.parent_id IS NOT NULL AND a.depth<30) SELECT scope_ids||coalesce(array_agg(DISTINCT id),'{}') INTO scope_ids FROM ancestors;
 FOREACH t IN ARRAY ARRAY['files','file_versions','knowledge_entries','source_edges','retention_holds','downloads','download_batches','access_requests','access_grants','access_invitations','organization_plans','tagging_plans','rollback_plans','declassifications','automation_schedules','automation_archives','processing_history','processing_embeddings','review_decisions','ingest_plans','uploads','collections','jobs','storage_objects','storage_runs','managed_objects','spaces','directories','tags','tag_dimensions','processing_candidate_plans','processing_knowledge_embeddings','scim_governance_plans','operation_recovery','notification_mail_outbox','automation_occurrences','rollback_reconciliations','task_handoff_events','automation_previews','storage_restore_requests','storage_upload_manifests'] LOOP
  IF NOT EXISTS(SELECT 1 FROM storage_reference_writers w JOIN pg_trigger tr ON tr.tgrelid=to_regclass('public.'||w.table_name) AND tr.tgname='storage_reference_gate' AND tr.tgenabled='O' WHERE w.table_name=t AND w.revision=1) THEN RETURN jsonb_build_object('unknown','STORAGE_REFERENCE_SCHEMA_INCOMPLETE');END IF;
  count_hits=0;
  FOR r IN EXECUTE format('SELECT to_jsonb(q) doc FROM %I q WHERE tenant_id=$1 LIMIT 10001',t) USING p_tenant LOOP
   nodes=nodes+1;IF nodes>10000 OR octet_length(r.doc::text)>4194304 THEN RETURN jsonb_build_object('unknown','STORAGE_REFERENCE_GRAPH_LIMIT');END IF;rowdoc=r.doc;
   IF t='files' THEN IF rowdoc->>'released_version_id'=ANY(SELECT x::text FROM unnest(p_versions)x) THEN count_hits=count_hits+1;END IF;CONTINUE;END IF;
   IF t='file_versions' AND rowdoc->>'id'=ANY(SELECT x::text FROM unnest(p_versions)x) THEN CONTINUE;END IF;
   IF t='managed_objects' AND rowdoc->>'id'=p_object::text THEN CONTINUE;END IF;
   -- Only the candidate's own terminal-decision metadata is self-contained audit evidence.
   -- Nested sources, grants, locators and unknown snapshot fields remain retained consumers.
   IF t='review_decisions' AND EXISTS(SELECT 1 FROM file_versions v WHERE v.tenant_id=p_tenant AND v.id=ANY(p_versions) AND v.id::text=rowdoc->>'candidate_id' AND v.snapshot_revision::text=rowdoc->>'snapshot_revision' AND rowdoc->>'decision'=CASE v.state WHEN 'rejected' THEN 'reject' WHEN 'revoked' THEN 'revoke' END AND jsonb_typeof(rowdoc->'snapshot')='object' AND NOT EXISTS(SELECT 1 FROM jsonb_object_keys(rowdoc->'snapshot') k WHERE k NOT IN('id','version_id','file_id','space_id','file_name','mime','size_bytes','sha256','state','security_state','processing_state','storage_state','scan_state','snapshot_revision','tag_ids','uploaded_by','requested_owner_id','created_at','fingerprint','effects')) AND NOT EXISTS(SELECT 1 FROM unnest(ekg_storage_json_uuids(rowdoc->'snapshot')) id WHERE id<>v.id AND id<>v.file_id AND id<>v.space_id AND id<>v.uploaded_by AND id IS DISTINCT FROM v.requested_owner_id AND NOT id=ANY(v.tag_ids))) THEN CONTINUE;END IF;
   IF t='storage_upload_manifests' AND rowdoc->>'state' IN('ready','aborted') AND rowdoc->>'managed_object_id'=p_object::text THEN
    IF EXISTS(SELECT 1 FROM managed_objects m WHERE m.tenant_id=p_tenant AND m.id=p_object AND m.connection_id=p_connection AND m.key=p_key AND m.key=rowdoc->>'key' AND m.sha256=rowdoc->>'sha256' AND m.provider_version_id=rowdoc->>'provider_version_id' AND m.binding_id::text=rowdoc->>'binding_id' AND m.size_bytes=(rowdoc->>'size_bytes')::bigint) THEN CONTINUE;END IF;
   END IF;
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

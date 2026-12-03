CREATE OR REPLACE FUNCTION ekg_storage_reference_gate() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$
DECLARE doc jsonb; previous_doc jsonb='{}'::jsonb; ids uuid[]; tenant uuid; v record;
BEGIN
 doc=to_jsonb(NEW);
 IF TG_OP='UPDATE' THEN previous_doc=to_jsonb(OLD);END IF;
 tenant=(doc->>'tenant_id')::uuid;
 IF tenant IS NULL THEN RETURN NEW;END IF;
 IF current_setting('ekg.tenant_id',true) IS DISTINCT FROM tenant::text THEN
  IF session_user=pg_get_userbyid((SELECT relowner FROM pg_class WHERE oid=TG_RELID)) THEN RETURN NEW;END IF;
  RAISE EXCEPTION 'STORAGE_REFERENCE_SCOPE';
 END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('storage-reference:'||tenant::text,0));
 IF octet_length(doc::text)>4194304 THEN RAISE EXCEPTION 'STORAGE_REFERENCE_GRAPH_LIMIT';END IF;
 ids=ekg_storage_json_uuids(doc);
 IF TG_TABLE_NAME='file_versions' THEN ids=array_remove(ids,(doc->>'id')::uuid);END IF;
 FOR v IN SELECT id,storage_state FROM file_versions WHERE tenant_id=tenant AND id=ANY(ids) ORDER BY id FOR SHARE LOOP
  IF v.storage_state IN('purging','purged') THEN RAISE EXCEPTION 'STORAGE_REFERENCE_PURGING';END IF;
 END LOOP;
 PERFORM id FROM files WHERE tenant_id=tenant AND id=ANY(ids) ORDER BY id FOR SHARE;
 IF TG_TABLE_NAME='file_versions' THEN
  IF TG_OP='UPDATE' THEN
   IF previous_doc->>'storage_state' IN('purging','purged') THEN
    IF doc->>'storage_state' NOT IN('purging','purged') OR doc->'locator' IS DISTINCT FROM previous_doc->'locator' OR doc->>'sha256' IS DISTINCT FROM previous_doc->>'sha256' THEN RAISE EXCEPTION 'STORAGE_REFERENCE_PURGING';END IF;
   END IF;
  END IF;
  IF TG_OP='INSERT' OR doc->'locator' IS DISTINCT FROM previous_doc->'locator' OR doc->'source' IS DISTINCT FROM previous_doc->'source' THEN
   IF EXISTS(SELECT 1 FROM storage_deletion_manifests d WHERE d.tenant_id=tenant AND d.state IN('purging','unknown','done') AND strpos(doc::text,to_jsonb(d.key)::text)>0 AND strpos(doc::text,to_jsonb(d.connection_id::text)::text)>0) THEN RAISE EXCEPTION 'STORAGE_REFERENCE_PURGING';END IF;
  END IF;
 ELSIF TG_TABLE_NAME<>'managed_objects' THEN
  IF EXISTS(SELECT 1 FROM storage_deletion_manifests d WHERE d.tenant_id=tenant AND d.state IN('purging','unknown','done') AND strpos(doc::text,to_jsonb(d.key)::text)>0 AND strpos(doc::text,to_jsonb(d.connection_id::text)::text)>0) THEN RAISE EXCEPTION 'STORAGE_REFERENCE_PURGING';END IF;
 END IF;
 RETURN NEW;
END $$;

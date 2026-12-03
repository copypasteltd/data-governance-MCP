CREATE OR REPLACE FUNCTION ekg_job_class(p_kind text) RETURNS text LANGUAGE sql IMMUTABLE STRICT SET search_path=public,pg_temp AS $$
 SELECT CASE WHEN p_kind='content.parse' THEN 'cpu'
 WHEN p_kind IN ('content.cleanup','storage.scan','storage.import','storage.write','storage.reconcile','storage.transfer','storage.purge','mail.delivery','processing.index','processing.ocr','processing.scan','processing.classify','automation.archive','automation.alerts') THEN 'io'
 ELSE NULL END
$$;

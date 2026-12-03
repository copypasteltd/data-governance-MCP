ALTER TABLE audit_events ADD CONSTRAINT audit_chain_fields CHECK((chain_seq IS NULL AND previous_hash IS NULL AND event_hash IS NULL) OR (chain_seq>0 AND previous_hash ~ '^[a-f0-9]{64}$' AND event_hash ~ '^[a-f0-9]{64}$'));
CREATE FUNCTION ekg_audit_append_only() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF current_user <> (SELECT pg_catalog.pg_get_userbyid(relowner) FROM pg_catalog.pg_class WHERE oid=TG_RELID) THEN RAISE EXCEPTION 'AUDIT_APPEND_ONLY' USING ERRCODE='42501'; END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; ELSIF TG_OP='UPDATE' THEN RETURN NEW; END IF;RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION ekg_audit_append_only() FROM PUBLIC;
CREATE TRIGGER audit_events_no_mutation BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION ekg_audit_append_only();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events FOR EACH STATEMENT EXECUTE FUNCTION ekg_audit_append_only();
CREATE TRIGGER security_events_no_mutation BEFORE UPDATE OR DELETE ON security_events FOR EACH ROW EXECUTE FUNCTION ekg_audit_append_only();
CREATE TRIGGER security_events_no_truncate BEFORE TRUNCATE ON security_events FOR EACH STATEMENT EXECUTE FUNCTION ekg_audit_append_only();

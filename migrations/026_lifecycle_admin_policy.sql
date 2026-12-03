-- Administrators may inspect/revoke invitations of their current tenant, never retarget credentials.
CREATE POLICY lifecycle_admin_read ON account_lifecycle_tokens FOR SELECT USING(
 purpose='invite' AND tenant_id::text=current_setting('ekg.tenant_id',true) AND EXISTS(
 SELECT 1 FROM memberships m JOIN accounts a ON a.id=m.account_id JOIN tenants t ON t.id=m.tenant_id
 WHERE m.tenant_id=account_lifecycle_tokens.tenant_id AND m.account_id::text=current_setting('ekg.account_id',true)
 AND m.state='active' AND NOT a.disabled AND t.state='active' AND 'tenant_admin'=ANY(m.roles)));
CREATE POLICY lifecycle_admin_revoke ON account_lifecycle_tokens FOR UPDATE USING(
 purpose='invite' AND tenant_id::text=current_setting('ekg.tenant_id',true) AND EXISTS(
 SELECT 1 FROM memberships m JOIN accounts a ON a.id=m.account_id JOIN tenants t ON t.id=m.tenant_id
 WHERE m.tenant_id=account_lifecycle_tokens.tenant_id AND m.account_id::text=current_setting('ekg.account_id',true)
 AND m.state='active' AND NOT a.disabled AND t.state='active' AND 'tenant_admin'=ANY(m.roles))) WITH CHECK(
 purpose='invite' AND tenant_id::text=current_setting('ekg.tenant_id',true));
CREATE POLICY lifecycle_mail_admin_read ON lifecycle_mail_outbox FOR SELECT USING(
 tenant_id::text=current_setting('ekg.tenant_id',true) AND EXISTS(
 SELECT 1 FROM memberships m JOIN accounts a ON a.id=m.account_id JOIN tenants t ON t.id=m.tenant_id
 WHERE m.tenant_id=lifecycle_mail_outbox.tenant_id AND m.account_id::text=current_setting('ekg.account_id',true)
 AND m.state='active' AND NOT a.disabled AND t.state='active' AND 'tenant_admin'=ANY(m.roles)));
CREATE FUNCTION ekg_lifecycle_identity_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=public,pg_temp AS $$
BEGIN
 IF ROW(NEW.id,NEW.purpose,NEW.token_hash,NEW.recipient_email,NEW.account_id,NEW.tenant_id,NEW.roles,NEW.created_by,NEW.credential_version,NEW.created_at,NEW.expires_at)
 IS DISTINCT FROM ROW(OLD.id,OLD.purpose,OLD.token_hash,OLD.recipient_email,OLD.account_id,OLD.tenant_id,OLD.roles,OLD.created_by,OLD.credential_version,OLD.created_at,OLD.expires_at)
 THEN RAISE EXCEPTION 'LIFECYCLE_IDENTITY_IMMUTABLE' USING ERRCODE='42501'; END IF;
 IF NEW.consumed_at IS DISTINCT FROM OLD.consumed_at AND NOT coalesce(OLD.token_hash=current_setting('ekg.lifecycle_token_hash',true),false)
 THEN RAISE EXCEPTION 'LIFECYCLE_EXACT_TOKEN_REQUIRED' USING ERRCODE='42501'; END IF;
 IF OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at OR OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
 THEN RAISE EXCEPTION 'LIFECYCLE_TERMINAL_IMMUTABLE' USING ERRCODE='42501'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER lifecycle_identity_guard BEFORE UPDATE ON account_lifecycle_tokens FOR EACH ROW EXECUTE FUNCTION ekg_lifecycle_identity_immutable();

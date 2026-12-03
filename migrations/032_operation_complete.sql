-- Opaque idempotency identifiers are not bearer credentials; all reads remain tenant+actor bound.
ALTER TABLE operation_recovery ALTER COLUMN request_key TYPE text USING request_key::text;
ALTER TABLE operation_recovery ADD CONSTRAINT operation_key_format CHECK(request_key~'^[A-Za-z0-9_-]{16,80}$');
ALTER TABLE operation_recovery ADD COLUMN execution_digest text CHECK(execution_digest IS NULL OR execution_digest~'^[a-f0-9]{64}$');
ALTER TABLE operation_recovery ADD COLUMN scope_refs jsonb NOT NULL DEFAULT '[]'::jsonb CHECK(jsonb_typeof(scope_refs)='array' AND jsonb_array_length(scope_refs)<=64);
ALTER TABLE operation_recovery ADD COLUMN target_digest text CHECK(target_digest IS NULL OR target_digest~'^[a-f0-9]{64}$');
ALTER TABLE operation_recovery ADD COLUMN confirmed_context_digest text CHECK(confirmed_context_digest IS NULL OR confirmed_context_digest~'^[a-f0-9]{64}$');
-- Notification email stores only existing in-app references plus separately encrypted material.
CREATE TABLE notification_mail_outbox(
 id uuid PRIMARY KEY,tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 notification_id uuid NOT NULL,recipient_account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,created_by uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 envelope jsonb NOT NULL,message_id text NOT NULL UNIQUE,state text NOT NULL DEFAULT 'planned' CHECK(state IN('planned','sending','unknown','sent','failed')),
 attempts integer NOT NULL DEFAULT 0,error_code text,sending_at timestamptz,accepted_at timestamptz,next_retry_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now(),expires_at timestamptz NOT NULL DEFAULT now()+interval '1 day',
 UNIQUE(tenant_id,notification_id,recipient_account_id),FOREIGN KEY(tenant_id,notification_id)REFERENCES notifications(tenant_id,id)ON DELETE CASCADE);
ALTER TABLE notification_mail_outbox ENABLE ROW LEVEL SECURITY;ALTER TABLE notification_mail_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_mail_scope ON notification_mail_outbox USING(tenant_id::text=current_setting('ekg.tenant_id',true) AND created_by::text=current_setting('ekg.account_id',true)) WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true) AND created_by::text=current_setting('ekg.account_id',true));
CREATE FUNCTION ekg_due_notification_mail(p_limit integer) RETURNS TABLE(id uuid,tenant_id uuid,created_by uuid)
LANGUAGE sql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$SELECT o.id,o.tenant_id,o.created_by FROM notification_mail_outbox o WHERE o.state='planned' AND o.expires_at>now() AND(o.next_retry_at IS NULL OR o.next_retry_at<=now()) ORDER BY o.created_at,o.id LIMIT greatest(0,least(p_limit,100))$$;
REVOKE ALL ON FUNCTION ekg_due_notification_mail(integer) FROM PUBLIC;

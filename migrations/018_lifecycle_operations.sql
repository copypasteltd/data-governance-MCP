-- Durable responsibilities contain metadata only. Secret delivery is AES-GCM encrypted separately.
CREATE TABLE operation_recovery (
 id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 actor_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 operation text NOT NULL CHECK (length(operation) BETWEEN 1 AND 100),
 request_key uuid NOT NULL, payload_digest text NOT NULL CHECK(payload_digest~'^[a-f0-9]{64}$'),
 preconditions_digest text NOT NULL CHECK(preconditions_digest~'^[a-f0-9]{64}$'),
 target_ref uuid, result_ref uuid,
 phase text NOT NULL DEFAULT 'prepared' CHECK(phase IN('prepared','unknown','confirmed','blocked')),
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL DEFAULT now()+interval '7 days',
 UNIQUE(tenant_id,actor_id,operation,request_key)
);
CREATE INDEX operation_recovery_page ON operation_recovery(tenant_id,actor_id,created_at DESC,id);
ALTER TABLE operation_recovery ENABLE ROW LEVEL SECURITY;
ALTER TABLE operation_recovery FORCE ROW LEVEL SECURITY;
CREATE POLICY operation_owner_scope ON operation_recovery USING(tenant_id::text=current_setting('ekg.tenant_id',true) AND actor_id::text=current_setting('ekg.account_id',true)) WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true) AND actor_id::text=current_setting('ekg.account_id',true));

CREATE TABLE lifecycle_mail_outbox (
 id uuid PRIMARY KEY REFERENCES account_lifecycle_tokens(id) ON DELETE CASCADE,
 tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE, created_by uuid REFERENCES accounts(id) ON DELETE CASCADE,
 token_hash text NOT NULL CHECK(token_hash~'^[a-f0-9]{64}$'),
 envelope jsonb NOT NULL,
 state text NOT NULL DEFAULT 'planned' CHECK(state IN('planned','sending','unknown','sent','failed')),
 message_id text NOT NULL UNIQUE,
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
 error_code text, next_retry_at timestamptz, sending_at timestamptz, accepted_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL
);
CREATE INDEX lifecycle_mail_due ON lifecycle_mail_outbox(state,next_retry_at,created_at);
ALTER TABLE lifecycle_mail_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE lifecycle_mail_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY lifecycle_mail_scope ON lifecycle_mail_outbox USING(
 (tenant_id::text=current_setting('ekg.tenant_id',true) AND created_by::text=current_setting('ekg.account_id',true)) OR
 token_hash=current_setting('ekg.lifecycle_token_hash',true) OR id::text=current_setting('ekg.lifecycle_delivery_id',true)) WITH CHECK(
 (tenant_id::text=current_setting('ekg.tenant_id',true) AND created_by::text=current_setting('ekg.account_id',true)) OR
 token_hash=current_setting('ekg.lifecycle_token_hash',true) OR id::text=current_setting('ekg.lifecycle_delivery_id',true));

CREATE TABLE tenant_mail_settings (
 tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
 enabled boolean NOT NULL DEFAULT false, endpoint_id text, sender_email text, username text,
 secret_envelope jsonb, revision integer NOT NULL DEFAULT 1 CHECK(revision>0), updated_by uuid REFERENCES accounts(id), updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE tenant_mail_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_mail_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_mail_scope ON tenant_mail_settings USING(tenant_id::text=current_setting('ekg.tenant_id',true)) WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true));

-- Metadata only: the runtime obtains bodies in exact tenant/id scopes and revalidates authority.
CREATE FUNCTION ekg_due_lifecycle_mail(p_limit integer) RETURNS TABLE(id uuid,tenant_id uuid,created_by uuid)
LANGUAGE sql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$
 SELECT o.id,o.tenant_id,o.created_by FROM lifecycle_mail_outbox o JOIN account_lifecycle_tokens t ON t.id=o.id
 WHERE o.state='planned' AND (o.next_retry_at IS NULL OR o.next_retry_at<=now()) AND o.expires_at>now()
 AND t.consumed_at IS NULL AND t.revoked_at IS NULL
 ORDER BY o.created_at,o.id LIMIT greatest(0,least(p_limit,100))
$$;
REVOKE ALL ON FUNCTION ekg_due_lifecycle_mail(integer) FROM PUBLIC;

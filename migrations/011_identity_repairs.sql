-- Conservative upgrade: legacy sessions retain their original authentication time.
ALTER TABLE accounts ADD COLUMN credential_version integer NOT NULL DEFAULT 1 CHECK (credential_version>0);
ALTER TABLE sessions ADD COLUMN credential_version integer NOT NULL DEFAULT 1;
ALTER TABLE sessions ADD COLUMN reauthenticated_at timestamptz;
UPDATE sessions SET reauthenticated_at=created_at;
ALTER TABLE sessions ALTER COLUMN reauthenticated_at SET DEFAULT now();
CREATE INDEX sessions_account_active ON sessions(account_id,created_at DESC,id) WHERE revoked_at IS NULL;
ALTER TABLE grant_bindings ADD COLUMN credential_version integer NOT NULL DEFAULT 1;
CREATE INDEX grants_subject_page ON grant_bindings(subject_id,created_at DESC,id);

-- Only token digests are persisted. Delivery material is kept outside PG in a private outbox.
CREATE TABLE account_lifecycle_tokens (
  id uuid PRIMARY KEY,
  purpose text NOT NULL CHECK (purpose IN ('invite','password_reset')),
  token_hash text NOT NULL UNIQUE CHECK (length(token_hash)=64),
  recipient_email text NOT NULL,
  account_id uuid REFERENCES accounts(id),
  tenant_id uuid REFERENCES tenants(id),
  roles text[] NOT NULL DEFAULT '{}',
  created_by uuid REFERENCES accounts(id),
  credential_version integer,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  revoked_at timestamptz,
  CHECK (expires_at>created_at AND expires_at<=created_at+interval '24 hours'),
  CHECK ((purpose='invite' AND tenant_id IS NOT NULL AND cardinality(roles)>0) OR (purpose='password_reset' AND account_id IS NOT NULL AND tenant_id IS NULL AND cardinality(roles)=0))
);
ALTER TABLE account_lifecycle_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_lifecycle_tokens FORCE ROW LEVEL SECURITY;
-- The consume path sets the exact unguessable digest before accessing a token.
-- Admin invitation creation is additionally scoped to its tenant and actor.
CREATE POLICY lifecycle_token_scope ON account_lifecycle_tokens
  USING (token_hash=current_setting('ekg.lifecycle_token_hash',true) OR
    (purpose='invite' AND tenant_id::text=current_setting('ekg.tenant_id',true) AND created_by::text=current_setting('ekg.account_id',true)))
  WITH CHECK (token_hash=current_setting('ekg.lifecycle_token_hash',true) OR
    (purpose='invite' AND tenant_id::text=current_setting('ekg.tenant_id',true) AND created_by::text=current_setting('ekg.account_id',true)));

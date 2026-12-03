-- Optional processors are disabled until a tenant administrator explicitly configures them.
CREATE TABLE processing_providers (
 tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 kind text NOT NULL CHECK(kind IN('embedding','chat','ocr','virus','classify')),
 revision integer NOT NULL CHECK(revision>0), enabled boolean NOT NULL DEFAULT false,
 root_id text NOT NULL CHECK(length(root_id) BETWEEN 1 AND 80), model text NOT NULL DEFAULT '',
 dimensions integer CHECK(dimensions BETWEEN 1 AND 4096),
 purposes text[] NOT NULL DEFAULT '{}', data_classes text[] NOT NULL DEFAULT '{}',
 secret_cipher text NOT NULL DEFAULT '', updated_by uuid NOT NULL REFERENCES accounts(id), updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,kind)
);
CREATE TABLE processing_embeddings (
 id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 version_id uuid NOT NULL,
 FOREIGN KEY(tenant_id,version_id) REFERENCES file_versions(tenant_id,id) ON DELETE CASCADE,
 source_hash text NOT NULL CHECK(source_hash~'^[a-f0-9]{64}$'), text_hash text NOT NULL CHECK(text_hash~'^[a-f0-9]{64}$'),
 chunk_id text NOT NULL, locator jsonb NOT NULL,
 provider_revision integer NOT NULL, root_id text NOT NULL, model text NOT NULL,
 dimensions integer NOT NULL CHECK(dimensions BETWEEN 1 AND 4096), vector double precision[] NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), CHECK(cardinality(vector)=dimensions),
 UNIQUE(tenant_id,version_id,chunk_id,provider_revision,root_id,model)
);
CREATE INDEX processing_embeddings_candidates ON processing_embeddings(tenant_id,provider_revision,created_at DESC,id);
CREATE TABLE processing_history (
 id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 actor_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 kind text NOT NULL CHECK(kind IN('answer','ocr','classify')),
 provider_kind text NOT NULL, provider_revision integer NOT NULL, purpose text NOT NULL,
 question_cipher text NOT NULL, response_cipher text NOT NULL, refs jsonb NOT NULL,
 feedback text CHECK(feedback IN('helpful','unhelpful')), feedback_train boolean NOT NULL DEFAULT false CHECK(feedback_train=false),
 created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL DEFAULT now()+interval '30 days'
);
CREATE INDEX processing_history_owner ON processing_history(tenant_id,actor_id,created_at DESC,id);
CREATE TABLE processing_budgets (
 tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 actor_id uuid NOT NULL REFERENCES accounts(id), client_binding text NOT NULL,
 window_start timestamptz NOT NULL, requests integer NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant_id,actor_id,client_binding,window_start)
);
ALTER TABLE processing_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE processing_providers FORCE ROW LEVEL SECURITY;
ALTER TABLE processing_embeddings ENABLE ROW LEVEL SECURITY;
ALTER TABLE processing_embeddings FORCE ROW LEVEL SECURITY;
ALTER TABLE processing_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE processing_history FORCE ROW LEVEL SECURITY;
ALTER TABLE processing_budgets ENABLE ROW LEVEL SECURITY;
ALTER TABLE processing_budgets FORCE ROW LEVEL SECURITY;
CREATE POLICY processing_provider_tenant ON processing_providers USING(tenant_id::text=current_setting('ekg.tenant_id',true)) WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true));
CREATE POLICY processing_embedding_tenant ON processing_embeddings USING(tenant_id::text=current_setting('ekg.tenant_id',true)) WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true));
CREATE POLICY processing_history_owner ON processing_history USING(tenant_id::text=current_setting('ekg.tenant_id',true) AND actor_id::text=current_setting('ekg.account_id',true)) WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true) AND actor_id::text=current_setting('ekg.account_id',true));
CREATE POLICY processing_budget_owner ON processing_budgets USING(tenant_id::text=current_setting('ekg.tenant_id',true) AND actor_id::text=current_setting('ekg.account_id',true)) WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true) AND actor_id::text=current_setting('ekg.account_id',true));

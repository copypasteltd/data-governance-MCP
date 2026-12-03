CREATE TABLE processing_candidate_plans (
 id uuid PRIMARY KEY,tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 actor_id uuid NOT NULL REFERENCES accounts(id),operation text NOT NULL CHECK(operation IN('archive','ocr')),
 key_hash text NOT NULL CHECK(key_hash~'^[a-f0-9]{64}$'),payload_digest text NOT NULL,
 source_version_id uuid NOT NULL,source_snapshot jsonb NOT NULL,target_space_id uuid NOT NULL,
 candidate_id uuid NOT NULL,file_id uuid NOT NULL,plan_id uuid NOT NULL,submission_id uuid NOT NULL,
 extraction jsonb,stage text NOT NULL DEFAULT 'prepared' CHECK(stage IN('prepared','copied','complete')),
 created_at timestamptz NOT NULL DEFAULT now(),UNIQUE(tenant_id,actor_id,operation,key_hash),
 FOREIGN KEY(tenant_id,source_version_id)REFERENCES file_versions(tenant_id,id),
 FOREIGN KEY(tenant_id,target_space_id)REFERENCES spaces(tenant_id,id)
);
ALTER TABLE processing_candidate_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE processing_candidate_plans FORCE ROW LEVEL SECURITY;
CREATE POLICY processing_candidate_owner ON processing_candidate_plans USING(tenant_id::text=current_setting('ekg.tenant_id',true) AND actor_id::text=current_setting('ekg.account_id',true))WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true) AND actor_id::text=current_setting('ekg.account_id',true));
CREATE TABLE processing_knowledge_embeddings (
 id uuid PRIMARY KEY,tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 version_id uuid NOT NULL,entry_id uuid NOT NULL,knowledge_revision integer NOT NULL,
 source_hash text NOT NULL CHECK(source_hash~'^[a-f0-9]{64}$'),text_hash text NOT NULL,
 chunk_id text NOT NULL,locator jsonb NOT NULL,provider_revision integer NOT NULL,
 root_id text NOT NULL,model text NOT NULL,dimensions integer NOT NULL CHECK(dimensions BETWEEN 1 AND 4096),
 vector double precision[] NOT NULL,CHECK(cardinality(vector)=dimensions),created_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(tenant_id,version_id)REFERENCES knowledge_entries(tenant_id,id)ON DELETE CASCADE,
 UNIQUE(tenant_id,version_id,chunk_id,provider_revision,root_id,model)
);
ALTER TABLE processing_knowledge_embeddings ENABLE ROW LEVEL SECURITY;
ALTER TABLE processing_knowledge_embeddings FORCE ROW LEVEL SECURITY;
CREATE POLICY processing_knowledge_tenant ON processing_knowledge_embeddings USING(tenant_id::text=current_setting('ekg.tenant_id',true))WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true));
CREATE INDEX processing_knowledge_candidates ON processing_knowledge_embeddings(tenant_id,provider_revision,created_at DESC,id);

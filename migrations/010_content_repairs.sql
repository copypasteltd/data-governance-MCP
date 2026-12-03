-- Immutable reviewer-visible maintainer and exact source references.
ALTER TABLE file_versions ADD COLUMN requested_owner_id uuid REFERENCES accounts(id);
ALTER TABLE knowledge_entries ADD COLUMN source_refs jsonb NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE knowledge_entries ADD CONSTRAINT knowledge_source_refs_array CHECK(jsonb_typeof(source_refs)='array' AND jsonb_array_length(source_refs)<=30);
CREATE TABLE source_edges(
  tenant_id uuid NOT NULL,
  knowledge_version_id uuid NOT NULL,
  ordinal integer NOT NULL CHECK(ordinal>=0 AND ordinal<30),
  source_version_id uuid NOT NULL,
  locator jsonb NOT NULL,
  verification text NOT NULL CHECK(verification IN('verified','unverified')),
  PRIMARY KEY(tenant_id,knowledge_version_id,ordinal),
  FOREIGN KEY(tenant_id,knowledge_version_id) REFERENCES knowledge_entries(tenant_id,id),
  FOREIGN KEY(tenant_id,source_version_id) REFERENCES file_versions(tenant_id,id),
  CHECK(jsonb_typeof(locator)='object')
);
ALTER TABLE source_edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE source_edges FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON source_edges USING(tenant_id::text=current_setting('ekg.tenant_id',true)) WITH CHECK(tenant_id::text=current_setting('ekg.tenant_id',true));
ALTER TABLE access_requests ADD COLUMN approval_snapshot jsonb;

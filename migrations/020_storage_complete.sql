-- Durable exact remote effects. RLS applies even to table owner; no expired/unknown release.
ALTER TABLE storage_connections ADD COLUMN endpoint_profile_id text;
CREATE TABLE storage_upload_manifests(
 id uuid PRIMARY KEY,tenant_id uuid NOT NULL,managed_object_id uuid NOT NULL,connection_id uuid NOT NULL,binding_id uuid NOT NULL,key text NOT NULL,sha256 text NOT NULL,size_bytes bigint NOT NULL CHECK(size_bytes>=0),
 config_revision integer NOT NULL,binding_revision integer NOT NULL,upload_id text,state text NOT NULL DEFAULT 'prepared' CHECK(state IN('prepared','initiating','uploading','completing','ready','unknown','aborting','aborted')),
 parts jsonb NOT NULL DEFAULT '[]',provider_version_id text,etag text,error_code text,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(tenant_id,id),UNIQUE(tenant_id,managed_object_id),FOREIGN KEY(tenant_id,managed_object_id) REFERENCES managed_objects(tenant_id,id),FOREIGN KEY(tenant_id,connection_id) REFERENCES storage_connections(tenant_id,id),CHECK(jsonb_typeof(parts)='array' AND jsonb_array_length(parts)<=10000)
);
CREATE TABLE storage_restore_requests(
 id uuid PRIMARY KEY,tenant_id uuid NOT NULL,connection_id uuid NOT NULL,binding_id uuid NOT NULL,object_id uuid,version_id uuid,key text NOT NULL,provider_version_id text NOT NULL,etag text,size_bytes bigint NOT NULL,
 config_revision integer NOT NULL,binding_revision integer NOT NULL,state text NOT NULL DEFAULT 'requested' CHECK(state IN('requested','pending','restored','expired','unknown','failed')),purpose text NOT NULL,
 requested_days integer NOT NULL CHECK(requested_days BETWEEN 1 AND 7),tier text NOT NULL CHECK(tier IN('Standard','Bulk')),fee_estimate jsonb NOT NULL,expires_at timestamptz,error_code text,created_by uuid NOT NULL REFERENCES accounts(id),created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(tenant_id,id),FOREIGN KEY(tenant_id,connection_id) REFERENCES storage_connections(tenant_id,id),FOREIGN KEY(tenant_id,binding_id) REFERENCES storage_bindings(tenant_id,id)
);
CREATE TABLE storage_deletion_manifests(
 id uuid PRIMARY KEY,tenant_id uuid NOT NULL,managed_object_id uuid NOT NULL,connection_id uuid NOT NULL,binding_id uuid NOT NULL,key text NOT NULL,provider_version_id text,etag text,sha256 text,size_bytes bigint NOT NULL,
 state text NOT NULL CHECK(state IN('manual_required','purging','done','unknown','blocked')),reason text NOT NULL,gate_evidence jsonb NOT NULL DEFAULT '{}',attempts jsonb NOT NULL DEFAULT '[]',created_by uuid NOT NULL REFERENCES accounts(id),created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(tenant_id,id),FOREIGN KEY(tenant_id,managed_object_id) REFERENCES managed_objects(tenant_id,id),CHECK(jsonb_typeof(attempts)='array')
);
DO $$ DECLARE t text; BEGIN FOREACH t IN ARRAY ARRAY['storage_upload_manifests','storage_restore_requests','storage_deletion_manifests'] LOOP EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',t);EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',t);EXECUTE format('CREATE POLICY tenant_isolation ON %I USING(tenant_id::text=current_setting(''ekg.tenant_id'',true)) WITH CHECK(tenant_id::text=current_setting(''ekg.tenant_id'',true))',t);END LOOP;END $$;

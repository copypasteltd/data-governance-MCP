ALTER TABLE tenants ADD COLUMN publication_epoch bigint NOT NULL DEFAULT 0 CHECK(publication_epoch>=0);
COMMENT ON COLUMN tenants.publication_epoch IS 'Release-only cache invalidations. Audience snapshot epoch is authz_epoch-publication_epoch; policy and revocation changes only advance authz_epoch.';

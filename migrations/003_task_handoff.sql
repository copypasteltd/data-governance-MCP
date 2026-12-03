ALTER TABLE jobs ADD COLUMN run_as_account_id uuid REFERENCES accounts(id);
CREATE INDEX jobs_run_as ON jobs(tenant_id,run_as_account_id,state);

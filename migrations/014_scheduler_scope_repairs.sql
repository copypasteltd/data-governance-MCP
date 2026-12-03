-- Optional narrowing for explicitly selected tenant workers/tests; never an authority.
-- It intersects any actor tenant and cannot increase global or per-tenant capacities.
CREATE OR REPLACE FUNCTION ekg_claim_job_limited(pclass text,p_cpu integer,p_io integer) RETURNS SETOF jobs
LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$
DECLARE chosen_job jobs; caller_tenant text:=nullif(current_setting('ekg.tenant_id',true),'');
 caller_account text:=nullif(current_setting('ekg.account_id',true),'');
 candidate_scope uuid[]:=string_to_array(nullif(current_setting('ekg.scheduler_tenant_ids',true),''),',')::uuid[];
BEGIN
 IF candidate_scope IS NOT NULL AND (cardinality(candidate_scope)<1 OR cardinality(candidate_scope)>16 OR array_position(candidate_scope,NULL) IS NOT NULL) THEN RAISE EXCEPTION 'SCHEDULER_SCOPE_INVALID' USING ERRCODE='22023'; END IF;
 IF pclass IS NULL OR pclass NOT IN ('cpu','io','any') OR p_cpu IS NULL OR p_cpu NOT BETWEEN 1 AND 2 OR p_io IS NULL OR p_io NOT BETWEEN 1 AND 2 THEN
  RAISE EXCEPTION 'SCHEDULER_CAPACITY_INVALID' USING ERRCODE='22023';
 END IF;
 IF caller_tenant IS NULL AND caller_account IS NOT NULL THEN RAISE EXCEPTION 'SCHEDULER_SCOPE_REQUIRED' USING ERRCODE='42501'; END IF;
 IF caller_tenant IS NOT NULL AND NOT EXISTS(SELECT 1 FROM memberships m JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id::text=caller_tenant AND a.id::text=caller_account AND m.state='active' AND NOT a.disabled) THEN
  RAISE EXCEPTION 'SCHEDULER_CALLER_REVOKED' USING ERRCODE='42501';
 END IF;
 PERFORM pg_advisory_xact_lock(8037012);
 SELECT j.* INTO chosen_job FROM jobs j JOIN tenants t ON t.id=j.tenant_id
 WHERE t.state='active' AND (caller_tenant IS NULL OR j.tenant_id::text=caller_tenant)
  AND (candidate_scope IS NULL OR j.tenant_id=ANY(candidate_scope))
  AND (pclass='any' OR ekg_job_class(j.kind)=pclass) AND ekg_job_class(j.kind) IS NOT NULL
  AND ((j.state IN ('queued','waiting_retry') AND j.run_after<=now()) OR (j.state='running' AND j.leased_until<=now()))
  AND (SELECT count(*) FROM jobs r WHERE r.state='running' AND r.leased_until>now() AND ekg_job_class(r.kind)=ekg_job_class(j.kind)) < CASE WHEN ekg_job_class(j.kind)='cpu' THEN p_cpu ELSE p_io END
  AND NOT EXISTS(SELECT 1 FROM jobs r WHERE r.tenant_id=j.tenant_id AND r.state='running' AND r.leased_until>now() AND ekg_job_class(r.kind)=ekg_job_class(j.kind))
  AND (ekg_job_class(j.kind)<>'io' OR ekg_job_connection(j) IS NULL OR NOT EXISTS(
    SELECT 1 FROM jobs r WHERE r.tenant_id=j.tenant_id AND r.state='running' AND r.leased_until>now() AND ekg_job_class(r.kind)='io' AND ekg_job_connection(r)=ekg_job_connection(j)))
 ORDER BY CASE WHEN ekg_job_class(j.kind)='cpu' THEN t.last_cpu_dispatched_at ELSE t.last_io_dispatched_at END,t.id,j.run_after,j.created_at,j.id
 FOR UPDATE OF j SKIP LOCKED LIMIT 1;
 IF chosen_job.id IS NULL THEN RETURN; END IF;
 UPDATE tenants SET last_dispatched_at=clock_timestamp(),
  last_cpu_dispatched_at=CASE WHEN ekg_job_class(chosen_job.kind)='cpu' THEN clock_timestamp() ELSE last_cpu_dispatched_at END,
  last_io_dispatched_at=CASE WHEN ekg_job_class(chosen_job.kind)='io' THEN clock_timestamp() ELSE last_io_dispatched_at END WHERE id=chosen_job.tenant_id;
 UPDATE jobs SET state='running',attempts=attempts+1,lease_token=lease_token+1,leased_until=clock_timestamp()+interval '90 seconds',updated_at=clock_timestamp()
 WHERE id=chosen_job.id RETURNING * INTO chosen_job;
 -- Unscoped admission gets only routing/lease metadata. Body is fetched afterwards
 -- by the server in a tenant-bound RLS transaction; never through this definer.
 IF caller_tenant IS NULL THEN chosen_job.payload:='{}'::jsonb;chosen_job.error_code:=NULL; END IF;
 RETURN NEXT chosen_job;
END $$;


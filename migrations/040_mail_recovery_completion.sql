-- Forward-only completion: bounded safe metadata and shared native IO admission.
ALTER TABLE operation_recovery DROP CONSTRAINT operation_recovery_scope_refs_check;
ALTER TABLE operation_recovery ADD CONSTRAINT operation_recovery_scope_refs_check CHECK(jsonb_typeof(scope_refs)='array' AND jsonb_array_length(scope_refs)<=256);
CREATE FUNCTION ekg_stale_notification_mail(p_limit integer) RETURNS TABLE(id uuid,tenant_id uuid,created_by uuid)
LANGUAGE sql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$
 SELECT o.id,o.tenant_id,o.created_by FROM notification_mail_outbox o WHERE o.state='sending' AND o.sending_at<now()-interval '5 minutes'
 ORDER BY o.sending_at,o.id LIMIT greatest(0,least(p_limit,100))
$$;
REVOKE ALL ON FUNCTION ekg_stale_notification_mail(integer) FROM PUBLIC;

CREATE TABLE global_mail_admission(
 delivery_id uuid PRIMARY KEY,endpoint_hash text NOT NULL CHECK(endpoint_hash~'^[a-f0-9]{64}$'),lease_token uuid NOT NULL,
 global_slot boolean NOT NULL,job_id uuid,state text NOT NULL CHECK(state IN('active','released','unknown')),
 leased_until timestamptz NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX global_mail_live ON global_mail_admission(state,leased_until,endpoint_hash);
ALTER TABLE global_mail_admission ENABLE ROW LEVEL SECURITY;ALTER TABLE global_mail_admission FORCE ROW LEVEL SECURITY;
CREATE POLICY global_mail_exact ON global_mail_admission USING(delivery_id::text=current_setting('ekg.lifecycle_delivery_id',true)) WITH CHECK(delivery_id::text=current_setting('ekg.lifecycle_delivery_id',true));
-- Legacy tenant-free public reset envelopes gain no synthetic actor or tenant.
UPDATE lifecycle_mail_outbox o SET created_by=NULL FROM account_lifecycle_tokens t WHERE t.id=o.id AND t.purpose='password_reset' AND t.created_by IS NULL AND t.tenant_id IS NULL AND o.tenant_id IS NULL;

CREATE FUNCTION ekg_admit_global_reset_mail(p_endpoint text,p_lease uuid,p_io integer,p_exact_id uuid DEFAULT NULL)
RETURNS TABLE(delivery_id uuid,lease_token uuid) LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$
DECLARE chosen uuid;
BEGIN
 IF p_endpoint IS NULL OR p_endpoint!~'^[a-f0-9]{64}$' OR p_lease IS NULL OR p_io IS NULL OR p_io NOT BETWEEN 1 AND 2 THEN RAISE EXCEPTION 'SCHEDULER_CAPACITY_INVALID' USING ERRCODE='22023';END IF;
 IF nullif(current_setting('ekg.tenant_id',true),'') IS NOT NULL OR nullif(current_setting('ekg.account_id',true),'') IS NOT NULL THEN RAISE EXCEPTION 'GLOBAL_MAIL_INTERNAL_SCOPE_REQUIRED' USING ERRCODE='42501';END IF;
 PERFORM pg_advisory_xact_lock(8037012);
 UPDATE global_mail_admission SET state='unknown',updated_at=now() WHERE state='active' AND leased_until<=clock_timestamp();
 IF (SELECT count(*) FROM jobs j WHERE j.state='running' AND j.leased_until>clock_timestamp() AND ekg_job_class(j.kind)='io')+(SELECT count(*)FROM global_mail_admission g WHERE g.state='active' AND g.global_slot AND g.leased_until>clock_timestamp())>=p_io THEN RETURN;END IF;
 IF EXISTS(SELECT 1 FROM global_mail_admission g WHERE g.state='active' AND g.endpoint_hash=p_endpoint AND g.leased_until>clock_timestamp())THEN RETURN;END IF;
 SELECT o.id INTO chosen FROM lifecycle_mail_outbox o JOIN account_lifecycle_tokens t ON t.id=o.id JOIN accounts a ON a.id=t.account_id
 WHERE o.tenant_id IS NULL AND o.created_by IS NULL AND o.state='planned' AND o.expires_at>clock_timestamp()
 AND t.purpose='password_reset' AND t.tenant_id IS NULL AND t.created_by IS NULL AND t.consumed_at IS NULL AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()
 AND t.token_hash=o.token_hash AND a.credential_version=t.credential_version AND NOT a.disabled AND lower(a.email)=lower(t.recipient_email)
 AND (p_exact_id IS NULL OR o.id=p_exact_id) AND NOT EXISTS(SELECT 1 FROM global_mail_admission g WHERE g.delivery_id=o.id)
 ORDER BY o.created_at,o.id FOR UPDATE OF o SKIP LOCKED LIMIT 1;
 IF chosen IS NULL THEN RETURN;END IF;
 INSERT INTO global_mail_admission(delivery_id,endpoint_hash,lease_token,global_slot,state,leased_until)VALUES(chosen,p_endpoint,p_lease,true,'active',clock_timestamp()+interval '90 seconds');
 UPDATE lifecycle_mail_outbox SET state='sending',sending_at=clock_timestamp(),attempts=attempts+1,error_code=NULL,updated_at=clock_timestamp() WHERE id=chosen;
 RETURN QUERY SELECT chosen,p_lease;
END $$;
REVOKE ALL ON FUNCTION ekg_admit_global_reset_mail(text,uuid,integer,uuid) FROM PUBLIC;

CREATE FUNCTION ekg_admit_mail_endpoint(p_delivery uuid,p_endpoint text,p_lease uuid,p_job uuid,p_io integer)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$
DECLARE tenant uuid; creator uuid;
BEGIN
 IF p_endpoint IS NULL OR p_endpoint!~'^[a-f0-9]{64}$' OR p_lease IS NULL OR p_io IS NULL OR p_io NOT BETWEEN 1 AND 2 THEN RAISE EXCEPTION 'SCHEDULER_CAPACITY_INVALID' USING ERRCODE='22023';END IF;
 SELECT o.tenant_id,o.created_by INTO tenant,creator FROM lifecycle_mail_outbox o WHERE o.id=p_delivery AND o.state='planned';
 IF tenant IS NULL THEN SELECT o.tenant_id,o.created_by INTO tenant,creator FROM notification_mail_outbox o WHERE o.id=p_delivery AND o.state='planned';END IF;
 IF tenant IS NULL OR tenant::text IS DISTINCT FROM current_setting('ekg.tenant_id',true) OR creator::text IS DISTINCT FROM current_setting('ekg.account_id',true) THEN RAISE EXCEPTION 'MAIL_ADMISSION_SCOPE' USING ERRCODE='42501';END IF;
 IF NOT EXISTS(SELECT 1 FROM jobs j WHERE j.id=p_job AND j.tenant_id=tenant AND j.created_by=creator AND j.state='running' AND j.leased_until>clock_timestamp() AND j.kind='mail.delivery' AND(coalesce(j.payload->>'delivery_id',j.payload->>'notification_delivery_id'))=p_delivery::text) THEN RAISE EXCEPTION 'LEASE_LOST' USING ERRCODE='42501';END IF;
 PERFORM pg_advisory_xact_lock(8037012);
 IF EXISTS(SELECT 1 FROM global_mail_admission g WHERE g.state='active' AND g.endpoint_hash=p_endpoint AND g.leased_until>clock_timestamp())THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM global_mail_admission g WHERE g.delivery_id=p_delivery)THEN RETURN false;END IF;
 INSERT INTO global_mail_admission(delivery_id,endpoint_hash,lease_token,global_slot,job_id,state,leased_until)VALUES(p_delivery,p_endpoint,p_lease,false,p_job,'active',clock_timestamp()+interval '90 seconds');RETURN true;
END $$;
REVOKE ALL ON FUNCTION ekg_admit_mail_endpoint(uuid,text,uuid,uuid,integer) FROM PUBLIC;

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
  AND ((SELECT count(*) FROM jobs r WHERE r.state='running' AND r.leased_until>now() AND ekg_job_class(r.kind)=ekg_job_class(j.kind)) + CASE WHEN ekg_job_class(j.kind)='io' THEN (SELECT count(*) FROM global_mail_admission g WHERE g.state='active' AND g.global_slot AND g.leased_until>clock_timestamp()) ELSE 0 END) < CASE WHEN ekg_job_class(j.kind)='cpu' THEN p_cpu ELSE p_io END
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

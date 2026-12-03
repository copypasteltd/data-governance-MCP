-- Recovery marks stale in-flight delivery unknown; it never resets it to planned.
CREATE FUNCTION ekg_stale_lifecycle_mail(p_limit integer) RETURNS TABLE(id uuid,tenant_id uuid,created_by uuid)
LANGUAGE sql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off AS $$
 SELECT o.id,o.tenant_id,o.created_by FROM lifecycle_mail_outbox o WHERE o.state='sending' AND o.sending_at<now()-interval '5 minutes'
 ORDER BY o.sending_at,o.id LIMIT greatest(0,least(p_limit,100))
$$;
REVOKE ALL ON FUNCTION ekg_stale_lifecycle_mail(integer) FROM PUBLIC;

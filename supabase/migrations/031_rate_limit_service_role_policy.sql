-- 031_rate_limit_service_role_policy.sql
--
-- Pre-auth rate limiting runs as service_role, but migration 022 enabled
-- FORCE ROW LEVEL SECURITY on rate_limit_buckets with a policy for
-- sv_runtime only, so the SECURITY INVOKER rate_limit_charge RPC is denied
-- and every pre-auth login fails closed (429). Grant service_role a policy
-- on this one non-tenant table; no tenant table is touched. The prior
-- BYPASSRLS bootstrap in postgres-init.sql only ran on empty volumes, so
-- upgraded installs need this forward migration instead.

DROP POLICY IF EXISTS rate_limit_buckets_service_role ON secretvault.rate_limit_buckets;
CREATE POLICY rate_limit_buckets_service_role ON secretvault.rate_limit_buckets
  TO service_role USING (true) WITH CHECK (true);

GRANT SELECT, INSERT, UPDATE, DELETE ON secretvault.rate_limit_buckets TO service_role;
GRANT EXECUTE ON FUNCTION secretvault.rate_limit_charge(TEXT, BIGINT) TO service_role;
GRANT EXECUTE ON FUNCTION secretvault.rate_limit_charge(TEXT, BIGINT) TO sv_runtime;

-- Atomic never-shorten cooldown write: a single upsert raises cooldown_until
-- to at least p_cooldown_until instead of a read-then-write that could
-- shorten an active cooldown under concurrency.
CREATE OR REPLACE FUNCTION secretvault.rate_limit_set_cooldown(
  p_bucket_key TEXT,
  p_cooldown_until BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
  v_cooldown_until BIGINT;
BEGIN
  IF p_cooldown_until IS NULL OR p_cooldown_until < 0 THEN
    RAISE EXCEPTION 'rate_limit_set_cooldown: cooldown_until must be a non-negative integer';
  END IF;
  INSERT INTO secretvault.rate_limit_buckets (bucket_key, window_start, count, cooldown_until, updated_at)
  VALUES (p_bucket_key, 0, 0, p_cooldown_until, now())
  ON CONFLICT (bucket_key) DO UPDATE
    SET cooldown_until = GREATEST(secretvault.rate_limit_buckets.cooldown_until, p_cooldown_until),
        updated_at = now()
  RETURNING rate_limit_buckets.cooldown_until INTO v_cooldown_until;
  RETURN v_cooldown_until;
END;
$$;

GRANT EXECUTE ON FUNCTION secretvault.rate_limit_set_cooldown(TEXT, BIGINT) TO service_role;
GRANT EXECUTE ON FUNCTION secretvault.rate_limit_set_cooldown(TEXT, BIGINT) TO sv_runtime;
REVOKE EXECUTE ON FUNCTION secretvault.rate_limit_set_cooldown(TEXT, BIGINT) FROM PUBLIC;

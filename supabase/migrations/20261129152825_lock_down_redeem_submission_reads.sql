-- Keep redemption submissions readable only by the database owner in Supabase Studio.
-- The public form and private order-management flow use SECURITY DEFINER RPCs.
ALTER TABLE public.redeem_submissions ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Allow public redeem submission reads" ON public.redeem_submissions;
DROP POLICY IF EXISTS "Allow authenticated redeem submission reads" ON public.redeem_submissions;

REVOKE ALL PRIVILEGES ON TABLE public.redeem_submissions
FROM PUBLIC, anon, authenticated, service_role;

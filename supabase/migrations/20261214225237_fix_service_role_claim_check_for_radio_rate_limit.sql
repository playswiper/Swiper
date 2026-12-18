create or replace function public.swiper_username_login_rate_limit(
  p_bucket_key text,
  p_limit integer default 8,
  p_window_seconds integer default 900
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_attempts integer;
  v_started timestamptz;
  v_now timestamptz := clock_timestamp();
  v_role text := coalesce(
    nullif(auth.jwt()->>'role',''),
    nullif(current_setting('request.jwt.claim.role', true),''),
    nullif(current_setting('request.jwt.claims', true),'')::jsonb->>'role',
    ''
  );
begin
  if v_role <> 'service_role' then
    raise exception 'Not authorized.' using errcode='42501';
  end if;
  if p_bucket_key is null or p_bucket_key !~ '^[a-f0-9]{64}$'
     or p_limit is null or p_limit < 1 or p_limit > 100
     or p_window_seconds is null or p_window_seconds < 60 or p_window_seconds > 3600 then
    raise exception 'Invalid rate limit request.';
  end if;

  insert into private.swiper_username_login_limits(bucket_key,window_started_at,attempts,updated_at)
  values(p_bucket_key,v_now,1,v_now)
  on conflict(bucket_key) do update
  set window_started_at = case
        when private.swiper_username_login_limits.window_started_at
             < v_now - make_interval(secs => p_window_seconds)
        then v_now else private.swiper_username_login_limits.window_started_at end,
      attempts = case
        when private.swiper_username_login_limits.window_started_at
             < v_now - make_interval(secs => p_window_seconds)
        then 1 else private.swiper_username_login_limits.attempts + 1 end,
      updated_at = v_now
  returning attempts,window_started_at into v_attempts,v_started;

  if random() < 0.01 then
    delete from private.swiper_username_login_limits
    where updated_at < v_now - interval '2 days';
  end if;

  return v_attempts <= p_limit;
end;
$function$;

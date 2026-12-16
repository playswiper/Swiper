-- Trade expiry is already run by the postgres-owned cron job:
-- select swiper_private.expire_trades();
-- Do not expose the global maintenance wrapper as a browser-callable RPC.
revoke execute on function public.swiper_trade_cleanup_expired() from public, anon, authenticated;

do $$
begin
  if has_function_privilege('anon','public.swiper_trade_cleanup_expired()','EXECUTE')
     or has_function_privilege('authenticated','public.swiper_trade_cleanup_expired()','EXECUTE') then
    raise exception 'Trade cleanup RPC is still executable by browser roles';
  end if;
  if not exists (
    select 1 from cron.job
    where jobname='swiper-expire-trades'
      and active
      and command ilike '%swiper_private.expire_trades%'
  ) then
    raise exception 'The postgres-owned trade expiry cron job is missing or inactive';
  end if;
end
$$;

-- A client-side timer is not proof that an ad was actually served.
-- Only a trusted server-side provider callback, authenticated with the
-- service_role key, may mark a session as verified.

alter table public.swiper_ad_watch_sessions
  add column if not exists provider_verified_at timestamptz,
  add column if not exists provider_event_id text;

create unique index if not exists swiper_ad_watch_sessions_provider_event_uidx
  on public.swiper_ad_watch_sessions(provider_event_id)
  where provider_event_id is not null;

create or replace function public.swiper_ad_watch_mark_verified(
  p_session_id uuid,
  p_provider_event_id text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $fn$
declare
  v_session public.swiper_ad_watch_sessions%rowtype;
  v_event_id text := nullif(pg_catalog.btrim(p_provider_event_id), '');
begin
  if (auth.jwt() ->> 'role') is distinct from 'service_role' then
    raise exception 'Only the trusted ad verification service can verify an ad';
  end if;

  if p_session_id is null
     or v_event_id is null
     or pg_catalog.length(v_event_id) > 200 then
    raise exception 'Invalid ad verification event';
  end if;

  select *
    into v_session
    from public.swiper_ad_watch_sessions
   where id = p_session_id
   for update;

  if not found then
    raise exception 'Ad watch session expired - start again';
  end if;

  if v_session.started_at > now()
     or v_session.started_at < now() - interval '5 minutes' then
    raise exception 'Ad watch session expired - start again';
  end if;

  if v_session.provider_verified_at is not null then
    raise exception 'Ad watch session has already been verified';
  end if;

  update public.swiper_ad_watch_sessions
     set provider_verified_at = now(),
         provider_event_id = v_event_id
   where id = p_session_id;

  return true;
end;
$fn$;

create or replace function public.swiper_ad_watch_complete(p_session_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $fn$
declare
 v_uid uuid:=auth.uid();
 v_session public.swiper_ad_watch_sessions%rowtype;
 v_today date:=(now() at time zone 'utc')::date;
 v_state public.swiper_ad_reward_state%rowtype;
 v_balance bigint;
 v_seconds integer;
 v_awarded integer:=0;
 v_no_ads_until timestamptz;
 v_is_anonymous boolean;
begin
 if v_uid is null then
  raise exception 'Sign in with a Swiper account to earn rewards';
 end if;

 select coalesce(u.is_anonymous,true) into v_is_anonymous
 from auth.users as u where u.id=v_uid;
 if coalesce(v_is_anonymous,true) then
  raise exception 'Sign in with a Swiper account to earn rewards';
 end if;

 select *
   into v_session
   from public.swiper_ad_watch_sessions
  where id=p_session_id and user_id=v_uid
  for update;

 if not found then
  raise exception 'Ad watch session expired - start again';
 end if;

 -- The elapsed-time check remains a secondary guard. Provider verification
 -- is the required proof; browser timers and client RPC calls cannot set it.
 if v_session.provider_verified_at is null
    or v_session.provider_event_id is null then
  raise exception 'The ad provider has not verified this advertisement';
 end if;

 v_seconds:=floor(extract(epoch from (now()-v_session.started_at)))::integer;
 if v_seconds < (case when v_session.purpose='coins' then 15 else 10 end) then
  raise exception 'Keep the ad visible until the timer finishes';
 end if;
 if v_seconds>300 then
  delete from public.swiper_ad_watch_sessions where id=p_session_id;
  raise exception 'Ad watch session expired - start again';
 end if;

 delete from public.swiper_ad_watch_sessions where id=p_session_id;

 insert into public.swiper_ad_reward_state(user_id,reward_day)
 values(v_uid,v_today) on conflict(user_id) do nothing;

 select * into v_state
 from public.swiper_ad_reward_state
 where user_id=v_uid
 for update;

 if v_state.reward_day<>v_today then
  update public.swiper_ad_reward_state
     set reward_day=v_today,coin_claims=0,adfree_progress=0,updated_at=now()
   where user_id=v_uid
   returning * into v_state;
 end if;

 if v_session.purpose='coins' then
  if v_state.coin_claims>=2 then
   raise exception 'Both 500-coin ad rewards have already been claimed today';
  end if;

  insert into public.swiper_shop_wallets(user_id)
  values(v_uid) on conflict(user_id) do nothing;

  update public.swiper_shop_wallets
     set points=points+500,updated_at=now()
   where user_id=v_uid
   returning points into v_balance;

  update public.swiper_ad_reward_state
     set coin_claims=coin_claims+1,updated_at=now()
   where user_id=v_uid;

  insert into public.swiper_shop_transactions(
    user_id,transaction_type,points_delta,description
  ) values(
    v_uid,'ad_reward',500,'Watched a provider-verified 15-second Shop ad'
  );

  v_awarded:=500;
 else
  if v_state.adfree_progress>=3 then
   update public.swiper_ad_reward_state
      set adfree_progress=0,ad_free_until=now()+interval '24 hours',updated_at=now()
    where user_id=v_uid;
  else
   update public.swiper_ad_reward_state
      set adfree_progress=adfree_progress+1,updated_at=now()
    where user_id=v_uid;
  end if;
 end if;

 select ad_free_until into v_no_ads_until
 from public.swiper_ad_reward_state where user_id=v_uid;

 return jsonb_build_object(
  'purpose',v_session.purpose,
  'points_awarded',v_awarded,
  'coin_claims',(select coin_claims from public.swiper_ad_reward_state where user_id=v_uid),
  'adfree_progress',(select adfree_progress from public.swiper_ad_reward_state where user_id=v_uid),
  'ad_free_until',v_no_ads_until,
  'points_remaining',v_balance
 );
end;
$fn$;

revoke all on function public.swiper_ad_watch_mark_verified(uuid,text) from public,anon,authenticated;
grant execute on function public.swiper_ad_watch_mark_verified(uuid,text) to service_role;

revoke execute on function public.swiper_ad_watch_complete(uuid) from public,anon;
grant execute on function public.swiper_ad_watch_complete(uuid) to authenticated;

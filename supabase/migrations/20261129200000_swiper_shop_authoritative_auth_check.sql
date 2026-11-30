-- Use the canonical Auth user record rather than the JWT's potentially stale
-- is_anonymous claim. Linking an identity can make auth.users.is_anonymous
-- false before an already-issued access token has been refreshed.

create or replace function public.swiper_ad_watch_start(p_purpose text)
returns jsonb
language plpgsql
security definer
set search_path=''
as $fn$
declare
 v_uid uuid:=auth.uid();
 v_id uuid;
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
 if p_purpose not in ('coins','adfree') then raise exception 'Invalid ad reward type'; end if;
 delete from public.swiper_ad_watch_sessions where user_id=v_uid and started_at<now()-interval '5 minutes';
 if exists(select 1 from public.swiper_ad_watch_sessions where user_id=v_uid) then raise exception 'Finish your current ad first'; end if;
 insert into public.swiper_ad_watch_sessions(user_id,purpose) values(v_uid,p_purpose) returning id into v_id;
 return jsonb_build_object('session_id',v_id,'purpose',p_purpose,'required_seconds',case when p_purpose='coins' then 15 else 10 end);
end;
$fn$;

create or replace function public.swiper_ad_watch_complete(p_session_id uuid)
returns jsonb
language plpgsql
security definer
set search_path=''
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
 select * into v_session from public.swiper_ad_watch_sessions where id=p_session_id and user_id=v_uid for update;
 if not found then raise exception 'Ad watch session expired - start again'; end if;
 v_seconds:=floor(extract(epoch from (now()-v_session.started_at)))::integer;
 if v_seconds < (case when v_session.purpose='coins' then 15 else 10 end) then raise exception 'Keep the ad visible until the timer finishes'; end if;
 if v_seconds>300 then delete from public.swiper_ad_watch_sessions where id=p_session_id; raise exception 'Ad watch session expired - start again'; end if;
 delete from public.swiper_ad_watch_sessions where id=p_session_id;
 insert into public.swiper_ad_reward_state(user_id,reward_day) values(v_uid,v_today) on conflict(user_id) do nothing;
 select * into v_state from public.swiper_ad_reward_state where user_id=v_uid for update;
 if v_state.reward_day<>v_today then
  update public.swiper_ad_reward_state set reward_day=v_today,coin_claims=0,adfree_progress=0,updated_at=now() where user_id=v_uid returning * into v_state;
 end if;
 if v_session.purpose='coins' then
  if v_state.coin_claims>=2 then raise exception 'Both 500-coin ad rewards have already been claimed today'; end if;
  insert into public.swiper_shop_wallets(user_id) values(v_uid) on conflict(user_id) do nothing;
  update public.swiper_shop_wallets set points=points+500,updated_at=now() where user_id=v_uid returning points into v_balance;
  update public.swiper_ad_reward_state set coin_claims=coin_claims+1,updated_at=now() where user_id=v_uid;
  insert into public.swiper_shop_transactions(user_id,transaction_type,points_delta,description) values(v_uid,'ad_reward',500,'Watched a 15-second Shop ad');
  v_awarded:=500;
 else
  if v_state.adfree_progress>=3 then
   update public.swiper_ad_reward_state set adfree_progress=0,ad_free_until=now()+interval '24 hours',updated_at=now() where user_id=v_uid;
  else
   update public.swiper_ad_reward_state set adfree_progress=adfree_progress+1,updated_at=now() where user_id=v_uid;
  end if;
 end if;
 select ad_free_until into v_no_ads_until from public.swiper_ad_reward_state where user_id=v_uid;
 return jsonb_build_object('purpose',v_session.purpose,'points_awarded',v_awarded,'coin_claims',(select coin_claims from public.swiper_ad_reward_state where user_id=v_uid),'adfree_progress',(select adfree_progress from public.swiper_ad_reward_state where user_id=v_uid),'ad_free_until',v_no_ads_until,'points_remaining',v_balance);
end;
$fn$;

create or replace function public.swiper_ad_reward_status()
returns jsonb
language plpgsql
security definer
set search_path=''
as $fn$
declare
 v_uid uuid:=auth.uid();
 v_state public.swiper_ad_reward_state%rowtype;
 v_today date:=(now() at time zone 'utc')::date;
 v_is_anonymous boolean;
begin
 if v_uid is null then
  raise exception 'Sign in with a Swiper account to view ad rewards';
 end if;
 select coalesce(u.is_anonymous,true) into v_is_anonymous
 from auth.users as u where u.id=v_uid;
 if coalesce(v_is_anonymous,true) then
  raise exception 'Sign in with a Swiper account to view ad rewards';
 end if;
 select * into v_state from public.swiper_ad_reward_state where user_id=v_uid;
 if not found or v_state.reward_day<>v_today then
  return jsonb_build_object('coin_claims',0,'adfree_progress',0,'ad_free_until',case when found then v_state.ad_free_until else null end);
 end if;
 return jsonb_build_object('coin_claims',v_state.coin_claims,'adfree_progress',v_state.adfree_progress,'ad_free_until',v_state.ad_free_until);
end;
$fn$;

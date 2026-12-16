create or replace function public.swiper_ad_reward_status()
returns jsonb language plpgsql security definer set search_path=''
as $fn$
declare v_uid uuid:=auth.uid(); v_state public.swiper_ad_reward_state%rowtype; v_today date:=(now() at time zone 'utc')::date;
begin
 if v_uid is null or coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false) then raise exception 'Sign in with a Swiper account to view ad rewards'; end if;
 select * into v_state from public.swiper_ad_reward_state where user_id=v_uid;
 if not found or v_state.reward_day<>v_today then
  return jsonb_build_object('coin_claims',0,'adfree_progress',0,'ad_free_until',case when found then v_state.ad_free_until else null end);
 end if;
 return jsonb_build_object('coin_claims',v_state.coin_claims,'adfree_progress',v_state.adfree_progress,'ad_free_until',v_state.ad_free_until);
end;
$fn$;
revoke execute on function public.swiper_ad_reward_status() from public,anon;
grant execute on function public.swiper_ad_reward_status() to authenticated;
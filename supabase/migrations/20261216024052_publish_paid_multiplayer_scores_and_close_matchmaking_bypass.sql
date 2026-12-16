-- Only paid, server-verified multiplayer results enter the global score table.
update public.swipe_match_results mr
set competitive_verified=false
where mr.competitive_verified=true
  and not exists (
    select 1 from public.swipe_room_players rp
    where rp.room_id=mr.room_id and rp.user_id=mr.user_id
      and rp.competitive_entry=true
  );

CREATE OR REPLACE FUNCTION public.swipe_record_completed_match(p_room_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'auth', 'pg_temp'
AS $function$
declare
 v_uid uuid:=auth.uid();
 v_result public.swipe_match_results%rowtype;
 v_profile public.swipe_profiles%rowtype;
 v_stats jsonb;
begin
 if v_uid is null or coalesce((auth.jwt()->>'is_anonymous')::boolean,false) then
  raise exception 'Sign in to record competitive match stats.';
 end if;
 select * into v_result from public.swipe_match_results
 where room_id=p_room_id and user_id=v_uid and finish_reason='eliminated'
 for update;
 if not found then return jsonb_build_object('recorded',false,'reason','no_completed_match'); end if;
 if not coalesce(v_result.competitive_verified,false) then
  return jsonb_build_object('recorded',false,'competitive',false,'reason','online_scoring_not_competitive');
 end if;
 if v_result.stats_recorded_at is not null then
  select * into v_profile from public.swipe_profiles where id=v_uid;
  return jsonb_build_object('recorded',false,'games_played',v_profile.games_played,'rank_name',v_profile.rank_name,'competitive',true);
 end if;
 insert into public.swipe_scores(player_name,score,mode,difficulty,user_id,room_id)
 values(v_result.player_name,v_result.score,'quick',null,v_uid,p_room_id)
 on conflict(room_id,user_id) where room_id is not null do nothing;
 v_stats:=public.swipe_record_game(v_result.score);
 update public.swipe_match_results set stats_recorded_at=clock_timestamp()
 where room_id=p_room_id and user_id=v_uid and competitive_verified=true;
 return coalesce(v_stats,'{}'::jsonb)||jsonb_build_object('recorded',true,'competitive',true);
end
$function$
;

-- swipe_find_match is an internal primitive; clients must use the entry-choice RPC.
revoke all on function public.swipe_find_match(integer) from public,anon,authenticated;

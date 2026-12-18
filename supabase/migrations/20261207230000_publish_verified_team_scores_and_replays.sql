
create or replace function public.swiper_publish_verified_match_score()
returns trigger language plpgsql security definer set search_path='pg_catalog','public','auth'
as $$
declare v_team_size integer; v_is_anonymous boolean;
begin
 if not new.competitive_verified or new.finish_reason<>'eliminated' or new.user_id is null then return new; end if;
 select team_size into v_team_size from public.swipe_rooms where id=new.room_id;
 if coalesce(v_team_size,1)<2 then return new; end if;
 select coalesce(is_anonymous,false) into v_is_anonymous from auth.users where id=new.user_id;
 if coalesce(v_is_anonymous,true) then return new; end if;
 insert into public.swipe_scores(player_name,score,mode,difficulty,created_at,user_id,room_id)
 values(left(new.player_name,20),greatest(0,least(1000000,new.score)),'quick','normal',clock_timestamp(),new.user_id,new.room_id)
 on conflict(room_id,user_id) where room_id is not null
 do update set player_name=excluded.player_name,score=excluded.score,mode='quick',
  difficulty='normal',created_at=clock_timestamp();
 return new;
end
$$;
revoke all on function public.swiper_publish_verified_match_score() from public,anon,authenticated;
drop trigger if exists swiper_publish_verified_match_score on public.swipe_match_results;
create trigger swiper_publish_verified_match_score
after insert or update of competitive_verified,score,outcome on public.swipe_match_results
for each row execute function public.swiper_publish_verified_match_score();

create or replace function public.swipe_record_completed_match(p_room_id uuid)
returns jsonb language plpgsql security definer set search_path='pg_catalog','public','auth','pg_temp'
as $$
declare v_uid uuid:=auth.uid(); v_result public.swipe_match_results%rowtype;
 v_profile public.swipe_profiles%rowtype; v_stats jsonb;
begin
 if v_uid is null or coalesce((auth.jwt()->>'is_anonymous')::boolean,false) then
  raise exception 'Sign in to record competitive match stats.';
 end if;
 select * into v_result from public.swipe_match_results
 where room_id=p_room_id and user_id=v_uid and finish_reason='eliminated' for update;
 if not found then return jsonb_build_object('recorded',false,'reason','no_completed_match'); end if;
 if not coalesce(v_result.competitive_verified,false) then
  return jsonb_build_object('recorded',false,'competitive',false,'reason','online_scoring_not_competitive');
 end if;
 if v_result.stats_recorded_at is not null then
  select * into v_profile from public.swipe_profiles where id=v_uid;
  return jsonb_build_object('recorded',false,'games_played',v_profile.games_played,
   'rank_name',v_profile.rank_name,'competitive',true);
 end if;
 v_stats:=public.swipe_record_game(v_result.score);
 update public.swipe_match_results set stats_recorded_at=clock_timestamp()
 where room_id=p_room_id and user_id=v_uid and competitive_verified=true;
 return coalesce(v_stats,'{}'::jsonb)||jsonb_build_object('recorded',true,'competitive',true);
end
$$;
revoke all on function public.swipe_record_completed_match(uuid) from public,anon;
grant execute on function public.swipe_record_completed_match(uuid) to authenticated;

create or replace function public.swiper_get_match_replay(p_room_id uuid)
returns jsonb language plpgsql security definer set search_path='pg_catalog','public','auth'
as $$
declare v_uid uuid:=auth.uid(); v_room public.swipe_rooms%rowtype; v_events jsonb;
begin
 select * into v_room from public.swipe_rooms where id=p_room_id;
 if not found or not (
  (v_uid is not null and exists(select 1 from public.swipe_room_players where room_id=p_room_id and user_id=v_uid))
  or exists(select 1 from public.swipe_scores where room_id=p_room_id and mode='quick')
 ) then raise exception 'Match replay not found.' using errcode='42501'; end if;
 select coalesce(jsonb_agg(jsonb_build_object('t',e.elapsed_ms,'lane',e.lane,'type',e.event_type,
  'x',e.x_pct,'floating',e.floating,'player',rp.player_name,'player_number',rp.player_number,
  'obstacle_index',e.obstacle_index) order by e.elapsed_ms,e.id),'[]'::jsonb)
 into v_events from public.swiper_match_replay_events e
 join public.swipe_room_players rp on rp.room_id=e.room_id and rp.user_id=e.user_id
 where e.room_id=p_room_id;
 return jsonb_build_object('room_id',p_room_id,'competitive',v_room.finish_reason='eliminated','events',v_events);
end
$$;
revoke all on function public.swiper_get_match_replay(uuid) from public;
grant execute on function public.swiper_get_match_replay(uuid) to anon,authenticated;

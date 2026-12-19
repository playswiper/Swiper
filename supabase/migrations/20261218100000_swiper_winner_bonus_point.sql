-- Award one server-authoritative bonus point to every player on the winning team.
-- This runs inside the existing collision transaction before match results are persisted.
create or replace function public.swiper_process_match_collisions(p_room_id uuid)
returns void language plpgsql security definer
set search_path to 'pg_catalog','public','auth'
as $function$
declare
  v_room public.swipe_rooms%rowtype;
  v_player public.swipe_room_players%rowtype;
  v_obstacle record;
  v_elapsed integer;
  v_lane integer;
  v_last integer;
  v_team_one_end_ms integer;
  v_team_two_end_ms integer;
  v_team_end_ms integer;
  v_winner smallint;
begin
  select * into v_room from public.swipe_rooms where id=p_room_id for update;
  if not found or v_room.status<>'playing' or v_room.score_started_at is null then return; end if;
  v_elapsed:=greatest(0,floor(extract(epoch from(clock_timestamp()-v_room.score_started_at))*1000)::integer);
  if v_elapsed<=0 then return; end if;
  v_elapsed:=least(v_elapsed,21600000);

  for v_player in
    select * from public.swipe_room_players
    where room_id=p_room_id and alive=true and user_id is not null
    order by player_number for update
  loop
    v_last:=v_player.last_resolved_obstacle_index;
    insert into public.swiper_match_replay_events
      (room_id,user_id,elapsed_ms,event_type,lane,x_pct,floating,obstacle_index)
    select p_room_id,v_player.user_id,o.spawn_ms,'spike',o.lane,103.2,false,o.obstacle_index
    from public.swiper_match_obstacles(p_room_id,v_elapsed) o
    where o.spawn_ms<=v_elapsed
    on conflict do nothing;

    for v_obstacle in
      select * from public.swiper_match_obstacles(p_room_id,v_elapsed)
      where collision_ms<=v_elapsed and obstacle_index>v_last
      order by obstacle_index
    loop
      select e.lane into v_lane
      from public.swiper_match_replay_events e
      where e.room_id=p_room_id and e.user_id=v_player.user_id
        and e.event_type='lane' and e.elapsed_ms<=v_obstacle.collision_ms
      order by e.elapsed_ms desc,e.id desc limit 1;
      v_lane:=coalesce(v_lane,0);
      if v_lane=v_obstacle.lane then
        insert into public.swiper_match_replay_events
          (room_id,user_id,elapsed_ms,event_type,lane,x_pct,floating,obstacle_index)
        values(p_room_id,v_player.user_id,v_obstacle.collision_ms,'collision',
               v_lane,16.6,false,v_obstacle.obstacle_index)
        on conflict do nothing;
        update public.swipe_room_players
        set alive=false,score=ceil(v_obstacle.collision_ms/1000.0)::integer,
            last_resolved_obstacle_index=v_obstacle.obstacle_index,
            last_seen_at=clock_timestamp()
        where id=v_player.id;
        v_last:=v_obstacle.obstacle_index;
        exit;
      end if;
      v_last:=v_obstacle.obstacle_index;
    end loop;
    update public.swipe_room_players
      set last_resolved_obstacle_index=greatest(last_resolved_obstacle_index,v_last)
    where id=v_player.id;
  end loop;

  if not exists(select 1 from public.swipe_room_players where room_id=p_room_id and team_number=1 and alive=true)
     or not exists(select 1 from public.swipe_room_players where room_id=p_room_id and team_number=2 and alive=true) then
    select max(e.elapsed_ms) filter(where rp.team_number=1),
           max(e.elapsed_ms) filter(where rp.team_number=2)
      into v_team_one_end_ms,v_team_two_end_ms
    from public.swiper_match_replay_events e
    join public.swipe_room_players rp on rp.room_id=e.room_id and rp.user_id=e.user_id
    where e.room_id=p_room_id and e.event_type='collision';
    v_team_one_end_ms:=coalesce(v_team_one_end_ms,v_elapsed);
    v_team_two_end_ms:=coalesce(v_team_two_end_ms,v_elapsed);
    v_team_end_ms:=case
      when not exists(select 1 from public.swipe_room_players where room_id=p_room_id and team_number=1 and alive=true)
        then v_team_one_end_ms else v_team_two_end_ms end;
    update public.swipe_room_players
      set alive=false,score=greatest(score,ceil(v_team_end_ms/1000.0)::integer),last_seen_at=clock_timestamp()
    where room_id=p_room_id and alive=true;
    v_winner:=case when v_team_one_end_ms>v_team_two_end_ms then 1
                   when v_team_two_end_ms>v_team_one_end_ms then 2 else null end;

    if v_winner is not null then
      update public.swipe_room_players set score=score+1
      where room_id=p_room_id and team_number=v_winner;
    end if;

    update public.swipe_rooms
      set status='finished',finished_at=coalesce(finished_at,clock_timestamp()),
          winner_team=v_winner,forfeit_team=null,finish_reason='eliminated'
    where id=p_room_id and status='playing';
    insert into public.swipe_match_results
      (room_id,user_id,player_name,team_number,score,outcome,finish_reason,competitive_verified)
    select p_room_id,rp.user_id,rp.player_name,rp.team_number,rp.score,
      case when v_winner is null then 'draw'
           when rp.team_number=v_winner then 'win' else 'loss' end,
      'eliminated',coalesce(rp.competitive_entry,false)
    from public.swipe_room_players rp
    where rp.room_id=p_room_id and rp.user_id is not null
    on conflict(room_id,user_id) do update
      set score=excluded.score,outcome=excluded.outcome,
          finish_reason=excluded.finish_reason,competitive_verified=excluded.competitive_verified;
  end if;
end
$function$;
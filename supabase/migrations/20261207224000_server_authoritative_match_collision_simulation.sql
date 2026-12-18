
-- Server-owned Quick Play collision simulation.
alter table public.swipe_room_players
  add column if not exists last_resolved_obstacle_index integer not null default -1;
alter table public.swiper_match_replay_events
  add column if not exists obstacle_index integer;
alter table public.swiper_match_replay_events
  drop constraint if exists swiper_match_replay_events_event_type_check;
alter table public.swiper_match_replay_events
  add constraint swiper_match_replay_events_event_type_check
  check (event_type in ('lane','spike','collision'));
create unique index if not exists swiper_match_replay_spike_once
  on public.swiper_match_replay_events(room_id,user_id,obstacle_index)
  where event_type='spike' and obstacle_index is not null;
create unique index if not exists swiper_match_replay_collision_once
  on public.swiper_match_replay_events(room_id,user_id,obstacle_index)
  where event_type='collision' and obstacle_index is not null;

create or replace function public.swiper_match_obstacles(p_room_id uuid,p_until_ms integer)
returns table(obstacle_index integer,lane integer,spawn_ms integer,collision_ms integer)
language plpgsql immutable security definer set search_path='pg_catalog','public'
as $$
declare
 v_text text:=p_room_id::text; v_state bigint:=2166136261;
 v_i integer; v_j integer; v_lane_random numeric; v_gap_random numeric;
 v_lane integer; v_spawn numeric:=0; v_gap numeric;
 v_collision_offset integer:=ceil(((-210+sqrt(75276::numeric))/18)*1000)::integer;
begin
 if p_room_id is null or p_until_ms is null or p_until_ms<0 then return; end if;
 if p_until_ms>21600000 then p_until_ms:=21600000; end if;
 for v_j in 1..length(v_text) loop
  v_state:=((v_state # ascii(substr(v_text,v_j,1))) * 16777619) % 4294967296;
 end loop;
 for v_i in 1..30000 loop
  if v_spawn>p_until_ms then exit; end if;
  v_state:=v_state # ((v_state << 13) & 4294967295);
  v_state:=v_state # (v_state >> 17);
  v_state:=v_state # ((v_state << 5) & 4294967295);
  v_lane_random:=v_state/4294967296.0;
  v_lane:=case when v_lane_random<0.5 then 0 else 1 end;
  v_state:=v_state # ((v_state << 13) & 4294967295);
  v_state:=v_state # (v_state >> 17);
  v_state:=v_state # ((v_state << 5) & 4294967295);
  v_gap_random:=v_state/4294967296.0;
  obstacle_index:=v_i-1; lane:=v_lane; spawn_ms:=round(v_spawn)::integer;
  collision_ms:=ceil(v_spawn+v_collision_offset)::integer;
  return next;
  v_gap:=greatest(320::numeric,1030-(v_spawn/1000.0)*16+v_gap_random*420-210);
  v_spawn:=v_spawn+v_gap;
 end loop;
end
$$;
revoke all on function public.swiper_match_obstacles(uuid,integer) from public,anon,authenticated;

create or replace function public.swiper_process_match_collisions(p_room_id uuid)
returns void language plpgsql security definer set search_path='pg_catalog','public','auth'
as $$
declare
 v_room public.swipe_rooms%rowtype; v_player public.swipe_room_players%rowtype;
 v_obstacle record; v_elapsed integer; v_lane integer; v_last integer;
 v_team_one integer; v_team_two integer; v_team_end_ms integer; v_winner smallint;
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
  where o.spawn_ms<=v_elapsed on conflict do nothing;
  for v_obstacle in
   select * from public.swiper_match_obstacles(p_room_id,v_elapsed)
   where collision_ms<=v_elapsed and obstacle_index>v_last order by obstacle_index
  loop
   select e.lane into v_lane from public.swiper_match_replay_events e
   where e.room_id=p_room_id and e.user_id=v_player.user_id
    and e.event_type='lane' and e.elapsed_ms<=v_obstacle.collision_ms
   order by e.elapsed_ms desc,e.id desc limit 1;
   v_lane:=coalesce(v_lane,0);
   if v_lane=v_obstacle.lane then
    insert into public.swiper_match_replay_events
     (room_id,user_id,elapsed_ms,event_type,lane,x_pct,floating,obstacle_index)
    values(p_room_id,v_player.user_id,v_obstacle.collision_ms,'collision',v_lane,16.6,false,v_obstacle.obstacle_index)
    on conflict do nothing;
    update public.swipe_room_players
     set alive=false,score=floor(v_obstacle.collision_ms/1000.0)::integer,
         last_resolved_obstacle_index=v_obstacle.obstacle_index,last_seen_at=clock_timestamp()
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
  if not exists(select 1 from public.swipe_room_players where room_id=p_room_id and team_number=1 and alive=true) then
   select coalesce(max(e.elapsed_ms),v_elapsed) into v_team_end_ms
   from public.swiper_match_replay_events e join public.swipe_room_players rp
    on rp.room_id=e.room_id and rp.user_id=e.user_id
   where e.room_id=p_room_id and rp.team_number=1 and e.event_type='collision';
  else
   select coalesce(max(e.elapsed_ms),v_elapsed) into v_team_end_ms
   from public.swiper_match_replay_events e join public.swipe_room_players rp
    on rp.room_id=e.room_id and rp.user_id=e.user_id
   where e.room_id=p_room_id and rp.team_number=2 and e.event_type='collision';
  end if;
  update public.swipe_room_players
   set alive=false,score=greatest(score,floor(v_team_end_ms/1000.0)::integer),last_seen_at=clock_timestamp()
   where room_id=p_room_id and alive=true;
  select coalesce(sum(score) filter(where team_number=1),0),
         coalesce(sum(score) filter(where team_number=2),0)
   into v_team_one,v_team_two from public.swipe_room_players where room_id=p_room_id;
  v_winner:=case when v_team_one>v_team_two then 1 when v_team_two>v_team_one then 2 else null end;
  update public.swipe_rooms set status='finished',finished_at=coalesce(finished_at,clock_timestamp()),
   winner_team=v_winner,forfeit_team=null,finish_reason='eliminated'
  where id=p_room_id and status='playing';
  insert into public.swipe_match_results
   (room_id,user_id,player_name,team_number,score,outcome,finish_reason,competitive_verified)
  select p_room_id,rp.user_id,rp.player_name,rp.team_number,rp.score,
   case when v_winner is null then 'draw' when rp.team_number=v_winner then 'win' else 'loss' end,
   'eliminated',true
  from public.swipe_room_players rp where rp.room_id=p_room_id and rp.user_id is not null
  on conflict(room_id,user_id) do update set score=excluded.score,outcome=excluded.outcome,
   finish_reason=excluded.finish_reason,competitive_verified=true;
 end if;
end
$$;
revoke all on function public.swiper_process_match_collisions(uuid) from public,anon,authenticated;

create or replace function public.swipe_update_match_lane(p_room_id uuid,p_lane integer)
returns boolean language plpgsql security definer set search_path='pg_catalog','public','auth'
as $$
declare v_uid uuid:=auth.uid(); v_room public.swipe_rooms%rowtype;
 v_player public.swipe_room_players%rowtype; v_now timestamptz:=clock_timestamp(); v_elapsed integer;
begin
 if v_uid is null then raise exception 'Sign in to update your match.' using errcode='42501'; end if;
 if p_room_id is null or p_lane is null or p_lane not in (0,1) then raise exception 'Invalid match lane.' using errcode='22023'; end if;
 select * into v_room from public.swipe_rooms where id=p_room_id for update;
 if not found or v_room.status<>'playing' then raise exception 'Active match not found.' using errcode='42501'; end if;
 if v_room.score_started_at is null or v_now<v_room.score_started_at then raise exception 'The match countdown has not finished.' using errcode='55000'; end if;
 perform public.swiper_process_match_collisions(p_room_id);
 select * into v_player from public.swipe_room_players where room_id=p_room_id and user_id=v_uid for update;
 if not found or not v_player.alive then raise exception 'Server verified that this player has been eliminated.' using errcode='42501'; end if;
 if v_player.lane=p_lane then update public.swipe_room_players set last_seen_at=v_now where id=v_player.id; return true; end if;
 if v_player.last_match_input_at is not null and v_now-v_player.last_match_input_at<interval '120 milliseconds' then return false; end if;
 v_elapsed:=greatest(0,floor(extract(epoch from(v_now-v_room.score_started_at))*1000)::integer);
 update public.swipe_room_players set lane=p_lane,match_input_count=match_input_count+1,
  last_match_input_at=v_now,last_seen_at=v_now where id=v_player.id;
 insert into public.swiper_match_replay_events(room_id,user_id,elapsed_ms,event_type,lane)
 values(p_room_id,v_uid,v_elapsed,'lane',p_lane);
 return true;
end
$$;
revoke all on function public.swipe_update_match_lane(uuid,integer) from public,anon;
grant execute on function public.swipe_update_match_lane(uuid,integer) to authenticated;

create or replace function public.swipe_match_heartbeat(p_room_id uuid)
returns boolean language plpgsql security definer set search_path='pg_catalog','public','auth'
as $$
declare v_uid uuid:=auth.uid(); v_room public.swipe_rooms%rowtype; v_stale integer;
begin
 if v_uid is null then raise exception 'Sign in to keep your match active.'; end if;
 select * into v_room from public.swipe_rooms where id=p_room_id for update;
 if not found or not exists(select 1 from public.swipe_room_players where room_id=p_room_id and user_id=v_uid) then return false; end if;
 update public.swipe_room_players set last_seen_at=clock_timestamp() where room_id=p_room_id and user_id=v_uid;
 if v_room.status='playing' then
  if v_room.score_started_at is null and clock_timestamp()>=v_room.started_at+interval '3 seconds' then
   update public.swipe_rooms set score_started_at=clock_timestamp()+interval '4 seconds'
   where id=p_room_id and score_started_at is null;
  end if;
  perform public.swiper_process_match_collisions(p_room_id);
  update public.swipe_room_players set alive=false
  where room_id=p_room_id and user_id<>v_uid and alive=true
   and last_seen_at<clock_timestamp()-interval '12 seconds';
  get diagnostics v_stale=row_count;
  if v_stale>0 then
   update public.swipe_rooms set status='finished',finished_at=coalesce(finished_at,clock_timestamp()),
    winner_team=null,forfeit_team=null,finish_reason='disconnect'
   where id=p_room_id and status='playing';
   insert into public.swipe_match_results
    (room_id,user_id,player_name,team_number,score,outcome,finish_reason,competitive_verified)
   select p_room_id,rp.user_id,rp.player_name,rp.team_number,rp.score,'no_contest','disconnect',false
   from public.swipe_room_players rp where rp.room_id=p_room_id and rp.user_id is not null
   on conflict(room_id,user_id) do nothing;
  end if;
 end if;
 return true;
end
$$;
revoke all on function public.swipe_match_heartbeat(uuid) from public,anon;
grant execute on function public.swipe_match_heartbeat(uuid) to authenticated;

create or replace function public.swipe_submit_match_score(p_room_id uuid,p_score integer)
returns jsonb language plpgsql security definer set search_path='pg_catalog','public','auth'
as $$
declare v_uid uuid:=auth.uid(); v_room public.swipe_rooms%rowtype; v_player public.swipe_room_players%rowtype;
begin
 if v_uid is null then raise exception 'Sign in to submit your match result.' using errcode='42501'; end if;
 if p_room_id is null then raise exception 'Match ID is required.' using errcode='22023'; end if;
 select * into v_room from public.swipe_rooms where id=p_room_id for update;
 if not found then raise exception 'Match not found.'; end if;
 if not exists(select 1 from public.swipe_room_players where room_id=p_room_id and user_id=v_uid) then
  raise exception 'You are not a player in this match.' using errcode='42501';
 end if;
 if v_room.status='playing' then perform public.swiper_process_match_collisions(p_room_id); end if;
 select * into v_room from public.swipe_rooms where id=p_room_id;
 select * into v_player from public.swipe_room_players where room_id=p_room_id and user_id=v_uid;
 if v_room.status='finished' then return public.swipe_match_status(p_room_id); end if;
 if v_room.status<>'playing' then raise exception 'This match is not currently playing.'; end if;
 if v_player.alive then
  raise exception 'The server has not verified an obstacle collision yet. Your submitted client score was ignored.' using errcode='55000';
 end if;
 return public.swipe_match_status(p_room_id);
end
$$;
revoke all on function public.swipe_submit_match_score(uuid,integer) from public,anon;
grant execute on function public.swipe_submit_match_score(uuid,integer) to authenticated;

create or replace function public.swiper_get_match_replay(p_room_id uuid)
returns jsonb language plpgsql security definer set search_path='pg_catalog','public','auth'
as $$
declare v_uid uuid:=auth.uid(); v_room public.swipe_rooms%rowtype; v_events jsonb;
begin
 if v_uid is null then raise exception 'Sign in to view match replay.' using errcode='42501'; end if;
 select * into v_room from public.swipe_rooms where id=p_room_id;
 if not found or not exists(select 1 from public.swipe_room_players where room_id=p_room_id and user_id=v_uid) then
  raise exception 'Match replay not found.' using errcode='42501';
 end if;
 select coalesce(jsonb_agg(jsonb_build_object('t',e.elapsed_ms,'lane',e.lane,'type',e.event_type,
  'x',e.x_pct,'floating',e.floating,'player',rp.player_name,'player_number',rp.player_number,
  'obstacle_index',e.obstacle_index) order by e.elapsed_ms,e.id),'[]'::jsonb)
 into v_events from public.swiper_match_replay_events e
 join public.swipe_room_players rp on rp.room_id=e.room_id and rp.user_id=e.user_id
 where e.room_id=p_room_id;
 return jsonb_build_object('room_id',p_room_id,'competitive',v_room.finish_reason='eliminated','events',v_events);
end
$$;
revoke all on function public.swiper_get_match_replay(uuid) from public,anon;
grant execute on function public.swiper_get_match_replay(uuid) to authenticated;

create or replace function public.swipe_record_match_obstacle(p_room_id uuid,p_lane integer,p_x_pct numeric,p_floating boolean default false)
returns boolean language plpgsql security definer set search_path='pg_catalog','public','auth'
as $$
begin
 raise exception 'Match obstacles are generated by the server and cannot be client-submitted.' using errcode='42501';
end
$$;
revoke all on function public.swipe_record_match_obstacle(uuid,integer,numeric,boolean) from public,anon,authenticated;

create or replace function public.swipe_match_status(p_room_id uuid)
returns jsonb language plpgsql security definer set search_path='pg_catalog','public','auth','pg_temp'
as $$
declare v_uid uuid:=auth.uid(); v_room public.swipe_rooms%rowtype;
 v_player_number integer; v_team integer; v_players jsonb; v_competitive boolean:=false;
begin
 if v_uid is null then raise exception 'Sign in to check your match.'; end if;
 select * into v_room from public.swipe_rooms where id=p_room_id;
 if not found or not exists(select 1 from public.swipe_room_players where room_id=p_room_id and user_id=v_uid) then
  raise exception 'Match not found for this account.';
 end if;
 select player_number,team_number into v_player_number,v_team
 from public.swipe_room_players where room_id=p_room_id and user_id=v_uid;
 select coalesce(jsonb_agg(jsonb_build_object(
  'player_number',rp.player_number,'team_number',rp.team_number,'player_name',rp.player_name,
  'score',case when rp.alive and v_room.status='playing'
   then greatest(rp.score,floor(extract(epoch from(now()-coalesce(v_room.score_started_at,v_room.started_at+interval '7 seconds'))))::integer)
   else rp.score end,
  'alive',rp.alive,'lane',rp.lane,'perk',rp.perk,'shield_charges',rp.shield_charges,
  'smoke_until',rp.smoke_until,'speed_until',rp.speed_until,'ceiling_spike_until',rp.ceiling_spike_until,
  'avatar_color',coalesce(p.avatar_color,'#70eee2'),'avatar_shape',coalesce(p.avatar_shape,'square'),
  'equipped_orbs',coalesce((select jsonb_agg(jsonb_build_object('id',o.id,'name',o.name,'rarity',o.rarity,
   'image_url',o.image_url,'slot',eo.slot,'rarity_color',r.color,'rarity_effect',r.effect) order by eo.slot)
   from public.swiper_equipped_orbs eo join public.swiper_orbs o on o.id=eo.orb_id
   join public.swiper_orb_rarities r on r.name=o.rarity
   where eo.user_id=rp.user_id and o.active),'[]'::jsonb)
 ) order by rp.player_number),'[]'::jsonb) into v_players
 from public.swipe_room_players rp left join public.swipe_profiles p on p.id=rp.user_id
 where rp.room_id=p_room_id;
 select v_room.status='finished' and v_room.finish_reason='eliminated'
  and not exists(select 1 from public.swipe_match_results mr where mr.room_id=p_room_id and mr.competitive_verified=false)
 into v_competitive;
 return jsonb_build_object('room_id',v_room.id,'status',v_room.status,'player_number',v_player_number,
  'team_number',v_team,'team_size',v_room.team_size,'max_players',v_room.max_players,'players',v_players,
  'started_at',v_room.started_at,'score_started_at',v_room.score_started_at,'finished_at',v_room.finished_at,
  'forfeit_team',v_room.forfeit_team,'winner_team',v_room.winner_team,'finish_reason',v_room.finish_reason,
  'competitive',coalesce(v_competitive,false),
  'competitive_reason',case when v_competitive then 'Server-verified obstacle collisions and survival times.'
   else 'This match is not eligible for competitive results.' end);
end
$$;
revoke all on function public.swipe_match_status(uuid) from public,anon;
grant execute on function public.swipe_match_status(uuid) to authenticated;

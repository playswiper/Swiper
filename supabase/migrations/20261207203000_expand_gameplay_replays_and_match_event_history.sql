-- Gameplay replay expansion: obstacle timelines, online match timelines,
-- replay access, and safe legacy score-to-run linking.

alter table public.swiper_score_run_events
  add column if not exists event_type text not null default 'lane',
  add column if not exists x_pct numeric(7,3),
  add column if not exists floating boolean not null default false,
  add column if not exists speed_pct_s numeric(7,3);
alter table public.swiper_score_run_events
  drop constraint if exists swiper_score_run_events_event_type_check;
alter table public.swiper_score_run_events
  add constraint swiper_score_run_events_event_type_check
  check (event_type in ('lane','spike'));

create table if not exists public.swiper_match_replay_events (
  id bigint generated always as identity primary key,
  room_id uuid not null references public.swipe_rooms(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  elapsed_ms integer not null check (elapsed_ms >= 0),
  event_type text not null check (event_type in ('lane','spike')),
  lane smallint not null check (lane in (0,1)),
  x_pct numeric(7,3),
  floating boolean not null default false,
  created_at timestamptz not null default clock_timestamp()
);
create index if not exists swiper_match_replay_events_room_time_idx
  on public.swiper_match_replay_events(room_id,elapsed_ms,id);
alter table public.swiper_match_replay_events enable row level security;
revoke all on public.swiper_match_replay_events from anon,authenticated;

create or replace function public.swiper_record_score_run_obstacle(
 p_run_id uuid,p_lane integer,p_x_pct numeric,p_floating boolean default false,p_speed_pct_s numeric default 0
) returns boolean language plpgsql security definer set search_path=''
as $$
declare v_uid uuid:=auth.uid(); v_run public.swiper_score_runs%rowtype; v_elapsed integer;
begin
 if v_uid is null or p_run_id is null or p_lane not in (0,1) or p_x_pct is null or p_x_pct<0 or p_x_pct>150 or p_speed_pct_s<0 or p_speed_pct_s>200 then
  raise exception 'Invalid replay event.' using errcode='22023';
 end if;
 select * into v_run from public.swiper_score_runs where id=p_run_id and user_id=v_uid for update;
 if not found or v_run.status<>'active' or v_run.paused_at is not null then raise exception 'Active score run not found.' using errcode='42501'; end if;
 v_elapsed:=greatest(0,floor(extract(epoch from(clock_timestamp()-v_run.started_at))*1000)::integer-v_run.paused_seconds*1000);
 if v_elapsed>21600000 then raise exception 'Run exceeded maximum duration.'; end if;
 insert into public.swiper_score_run_events(run_id,user_id,elapsed_ms,lane,event_type,x_pct,floating,speed_pct_s)
 values(p_run_id,v_uid,v_elapsed,p_lane,'spike',p_x_pct,p_floating,p_speed_pct_s);
 return true;
end
$$;
revoke all on function public.swiper_record_score_run_obstacle(uuid,integer,numeric,boolean,numeric) from public,anon;
grant execute on function public.swiper_record_score_run_obstacle(uuid,integer,numeric,boolean,numeric) to authenticated;

create or replace function public.swipe_update_match_lane(p_room_id uuid,p_lane integer)
returns boolean language plpgsql security definer set search_path=''
as $$
declare v_uid uuid:=auth.uid(); v_room public.swipe_rooms%rowtype; v_player public.swipe_room_players%rowtype; v_now timestamptz:=clock_timestamp();
begin
 if v_uid is null then raise exception 'Sign in to update your match.' using errcode='42501'; end if;
 if p_room_id is null or p_lane is null or p_lane not in (0,1) then raise exception 'Invalid match lane.' using errcode='22023'; end if;
 select * into v_room from public.swipe_rooms where id=p_room_id for update;
 if not found or v_room.status<>'playing' then raise exception 'Active match not found.' using errcode='42501'; end if;
 if v_room.score_started_at is null or v_now<v_room.score_started_at then raise exception 'The match countdown has not finished.' using errcode='55000'; end if;
 select * into v_player from public.swipe_room_players where room_id=p_room_id and user_id=v_uid for update;
 if not found or not v_player.alive then raise exception 'You are not an active player in this match.' using errcode='42501'; end if;
 if v_player.lane=p_lane then update public.swipe_room_players set last_seen_at=v_now where id=v_player.id; return true; end if;
 if v_player.last_match_input_at is not null and v_now-v_player.last_match_input_at<interval '120 milliseconds' then return false; end if;
 update public.swipe_room_players set lane=p_lane,match_input_count=match_input_count+1,last_match_input_at=v_now,last_seen_at=v_now where id=v_player.id;
 insert into public.swiper_match_replay_events(room_id,user_id,elapsed_ms,event_type,lane)
 values(p_room_id,v_uid,greatest(0,floor(extract(epoch from(v_now-v_room.score_started_at))*1000)::integer),'lane',p_lane);
 return true;
end
$$;
revoke all on function public.swipe_update_match_lane(uuid,integer) from public,anon;
grant execute on function public.swipe_update_match_lane(uuid,integer) to authenticated;

create or replace function public.swipe_record_match_obstacle(
 p_room_id uuid,p_lane integer,p_x_pct numeric,p_floating boolean default false
) returns boolean language plpgsql security definer set search_path=''
as $$
declare v_uid uuid:=auth.uid(); v_room public.swipe_rooms%rowtype; v_player public.swipe_room_players%rowtype; v_now timestamptz:=clock_timestamp();
begin
 if v_uid is null or p_room_id is null or p_lane not in (0,1) or p_x_pct is null or p_x_pct<0 or p_x_pct>150 then raise exception 'Invalid match replay event.' using errcode='22023'; end if;
 select * into v_room from public.swipe_rooms where id=p_room_id;
 if not found or v_room.status<>'playing' or v_room.score_started_at is null or v_now<v_room.score_started_at then raise exception 'Active match not found.' using errcode='42501'; end if;
 select * into v_player from public.swipe_room_players where room_id=p_room_id and user_id=v_uid;
 if not found then raise exception 'You are not a player in this match.' using errcode='42501'; end if;
 insert into public.swiper_match_replay_events(room_id,user_id,elapsed_ms,event_type,lane,x_pct,floating)
 values(p_room_id,v_uid,greatest(0,floor(extract(epoch from(v_now-v_room.score_started_at))*1000)::integer),'spike',p_lane,p_x_pct,p_floating);
 return true;
end
$$;
revoke all on function public.swipe_record_match_obstacle(uuid,integer,numeric,boolean) from public,anon;
grant execute on function public.swipe_record_match_obstacle(uuid,integer,numeric,boolean) to authenticated;

create or replace function public.swiper_get_score_replay(p_score_id bigint)
returns jsonb language plpgsql security definer set search_path=''
as $$
declare v_run uuid; v_result jsonb;
begin
 select s.replay_run_id into v_run from public.swipe_scores s where s.id=p_score_id;
 if v_run is null then raise exception 'Replay is not available for this score.'; end if;
 select jsonb_build_object('score_id',p_score_id,'events',
  coalesce(jsonb_agg(jsonb_build_object('t',e.elapsed_ms,'lane',e.lane,'type',e.event_type,'x',e.x_pct,'floating',e.floating,'speed',e.speed_pct_s) order by e.elapsed_ms,e.id),'[]'::jsonb))
 into v_result from public.swiper_score_run_events e where e.run_id=v_run;
 return coalesce(v_result,jsonb_build_object('score_id',p_score_id,'events','[]'::jsonb));
end
$$;
revoke all on function public.swiper_get_score_replay(bigint) from public;
grant execute on function public.swiper_get_score_replay(bigint) to anon,authenticated;

create or replace function public.swiper_get_match_replay(p_room_id uuid)
returns jsonb language plpgsql security definer set search_path=''
as $$
declare v_uid uuid:=auth.uid(); v_room public.swipe_rooms%rowtype; v_events jsonb;
begin
 if v_uid is null then raise exception 'Sign in to view match replay.' using errcode='42501'; end if;
 select * into v_room from public.swipe_rooms where id=p_room_id;
 if not found or not exists(select 1 from public.swipe_room_players where room_id=p_room_id and user_id=v_uid) then raise exception 'Match replay not found.' using errcode='42501'; end if;
 select coalesce(jsonb_agg(jsonb_build_object('t',e.elapsed_ms,'lane',e.lane,'type',e.event_type,'x',e.x_pct,'floating',e.floating,'player',rp.player_name,'player_number',rp.player_number) order by e.elapsed_ms,e.id),'[]'::jsonb)
 into v_events from public.swiper_match_replay_events e
 join public.swipe_room_players rp on rp.room_id=e.room_id and rp.user_id=e.user_id
 where e.room_id=p_room_id;
 return jsonb_build_object('room_id',p_room_id,'competitive',false,'events',v_events);
end
$$;
revoke all on function public.swiper_get_match_replay(uuid) from public,anon;
grant execute on function public.swiper_get_match_replay(uuid) to authenticated;

with candidates as (
 select s.id score_id,r.id run_id,
 row_number() over(partition by s.id order by abs(extract(epoch from(s.created_at-r.completed_at)))) score_rank,
 row_number() over(partition by r.id order by abs(extract(epoch from(s.created_at-r.completed_at)))) run_rank
 from public.swipe_scores s join public.swiper_score_runs r
 on r.user_id=s.user_id and r.mode=s.mode and r.status='completed'
 and r.completed_at between s.created_at-interval '10 minutes' and s.created_at+interval '10 minutes'
 and (r.score=s.score or abs(r.score-s.score)<=1)
 where s.replay_run_id is null
)
update public.swipe_scores s set replay_run_id=c.run_id
from candidates c where s.id=c.score_id and c.score_rank=1 and c.run_rank=1
 and exists(select 1 from public.swiper_score_run_events e where e.run_id=c.run_id);

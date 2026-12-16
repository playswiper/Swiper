
alter table public.swiper_score_runs
  add column if not exists leaderboard_enabled boolean not null default false;

alter table public.swipe_scores
  add column if not exists replay_run_id uuid references public.swiper_score_runs(id) on delete set null;

create unique index if not exists swipe_scores_replay_run_id_uidx
  on public.swipe_scores(replay_run_id) where replay_run_id is not null;

create table if not exists public.swiper_score_run_events (
  id bigint generated always as identity primary key,
  run_id uuid not null references public.swiper_score_runs(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  elapsed_ms integer not null check (elapsed_ms >= 0),
  lane smallint not null check (lane in (0,1)),
  created_at timestamptz not null default clock_timestamp()
);
create index if not exists swiper_score_run_events_replay_idx
  on public.swiper_score_run_events(run_id, elapsed_ms, id);
alter table public.swiper_score_run_events enable row level security;
revoke all on public.swiper_score_run_events from anon, authenticated;

drop function if exists public.swiper_start_score_run(text,text);
create or replace function public.swiper_start_score_run(
  p_mode text,
  p_difficulty text default null,
  p_leaderboard_enabled boolean default false
) returns uuid
language plpgsql security definer set search_path=''
as $function$
declare v_uid uuid:=auth.uid(); v_run uuid; v_anonymous boolean; v_balance bigint;
begin
  if v_uid is null then raise exception 'Sign in with a registered account to start a leaderboard run.' using errcode='42501'; end if;
  select coalesce(is_anonymous,true) into v_anonymous from auth.users where id=v_uid;
  if coalesce(v_anonymous,true) then raise exception 'Guest scores cannot be entered on the leaderboard.' using errcode='42501'; end if;
  if p_mode is null or p_mode not in ('practice','bot') then raise exception 'Invalid solo run mode.'; end if;
  if (p_mode='bot' and (p_difficulty is null or p_difficulty not in ('easy','normal','hard','expert','impossible')))
     or (p_mode='practice' and p_difficulty is not null) then raise exception 'Invalid run difficulty.'; end if;
  if not exists(select 1 from public.swipe_profiles p where p.id=v_uid
    and nullif(btrim(p.username),'') is not null and coalesce(p.is_deleted,false)=false
    and (not coalesce(p.is_banned,false) or (p.banned_until is not null and p.banned_until<=now()))) then
    raise exception 'Your Swiper profile cannot submit scores.' using errcode='42501';
  end if;
  perform pg_advisory_xact_lock(hashtextextended(v_uid::text,0));
  update public.swiper_score_runs set status='abandoned' where user_id=v_uid and status='active';
  if coalesce(p_leaderboard_enabled,false) then
    insert into public.swiper_shop_wallets(user_id,points) values(v_uid,0) on conflict(user_id) do nothing;
    select points into v_balance from public.swiper_shop_wallets where user_id=v_uid for update;
    if coalesce(v_balance,0)<350 then raise exception 'You need 350 coins to enter the leaderboard. Your balance is %.',coalesce(v_balance,0); end if;
    update public.swiper_shop_wallets set points=points-350,updated_at=now() where user_id=v_uid;
    insert into public.swiper_shop_transactions(user_id,transaction_type,points_delta,description)
      values(v_uid,'leaderboard_entry',-350,'Leaderboard entry fee — 350 coins');
  end if;
  insert into public.swiper_score_runs(user_id,mode,difficulty,leaderboard_enabled,last_lane)
    values(v_uid,p_mode,p_difficulty,coalesce(p_leaderboard_enabled,false),0) returning id into v_run;
  insert into public.swiper_score_run_events(run_id,user_id,elapsed_ms,lane) values(v_run,v_uid,0,0);
  return v_run;
end
$function$;

create or replace function public.swiper_record_score_run_move(p_run_id uuid,p_lane integer)
returns integer language plpgsql security definer set search_path=''
as $function$
declare v_uid uuid:=auth.uid(); v_run public.swiper_score_runs%rowtype; v_count integer; v_elapsed integer;
begin
 if v_uid is null then raise exception 'Sign in required.' using errcode='42501'; end if;
 if p_lane not in (0,1) then raise exception 'Invalid lane.'; end if;
 if exists(select 1 from auth.users u where u.id=v_uid and coalesce(u.is_anonymous,true)) then raise exception 'Guest runs cannot submit leaderboard scores.' using errcode='42501'; end if;
 select * into v_run from public.swiper_score_runs where id=p_run_id and user_id=v_uid for update;
 if not found or v_run.status<>'active' then raise exception 'This score run is no longer active.'; end if;
 if v_run.paused_at is not null then raise exception 'Resume your run before moving.'; end if;
 if v_run.last_lane is not distinct from p_lane then return v_run.input_count; end if;
 if v_run.last_input_at is not null and clock_timestamp()-v_run.last_input_at<interval '120 milliseconds' then raise exception 'Please slow down your lane changes.'; end if;
 v_elapsed:=greatest(0,floor(extract(epoch from(clock_timestamp()-v_run.started_at))*1000)::integer-v_run.paused_seconds*1000);
 update public.swiper_score_runs set input_count=input_count+1,last_lane=p_lane,last_input_at=clock_timestamp()
   where id=p_run_id returning input_count into v_count;
 insert into public.swiper_score_run_events(run_id,user_id,elapsed_ms,lane) values(p_run_id,v_uid,v_elapsed,p_lane);
 return v_count;
end
$function$;

create or replace function public.swipe_submit_score(p_run_id uuid)
returns jsonb language plpgsql security definer set search_path=''
as $function$
declare
 v_uid uuid:=auth.uid(); v_run public.swiper_score_runs%rowtype; v_username text; v_score integer;
 v_score_id bigint; v_ranked jsonb; v_anonymous boolean; v_elapsed integer; v_required_inputs integer;
begin
 if v_uid is null then raise exception 'Sign in with a registered Swiper account to submit scores.' using errcode='42501'; end if;
 select coalesce(is_anonymous,true) into v_anonymous from auth.users where id=v_uid;
 if coalesce(v_anonymous,true) then raise exception 'Guest scores are not eligible for the leaderboard.' using errcode='42501'; end if;
 select * into v_run from public.swiper_score_runs where id=p_run_id and user_id=v_uid for update;
 if not found or v_run.status<>'active' then raise exception 'This run is invalid, expired, or already submitted.' using errcode='42501'; end if;
 if v_run.paused_at is not null then raise exception 'Resume your run before submitting it.'; end if;
 v_elapsed:=floor(extract(epoch from(clock_timestamp()-v_run.started_at)))::integer-v_run.paused_seconds-2;
 if v_elapsed<1 then raise exception 'Finish at least one second of gameplay before submitting.'; end if;
 if v_elapsed>21600 then raise exception 'This run exceeded the maximum allowed duration.'; end if;
 v_required_inputs:=greatest(1,ceil(v_elapsed::numeric/20)::integer);
 if v_run.input_count<v_required_inputs then raise exception 'This run is missing required lane-change activity.'; end if;
 v_score:=greatest(0,v_elapsed);
 select p.username into v_username from public.swipe_profiles p where p.id=v_uid and coalesce(p.is_deleted,false)=false
   and (not coalesce(p.is_banned,false) or (p.banned_until is not null and p.banned_until<=now())) for update;
 if not found or nullif(btrim(v_username),'') is null then raise exception 'Your Swiper profile cannot submit scores.' using errcode='42501'; end if;
 update public.swiper_score_runs set status='completed',score=v_score,completed_at=clock_timestamp() where id=p_run_id;
 if not v_run.leaderboard_enabled then return jsonb_build_object('leaderboard_enabled',false,'score',v_score,'recorded',true); end if;
 if exists(select 1 from public.swipe_scores s where s.user_id=v_uid and s.created_at>clock_timestamp()-interval '2 seconds') then raise exception 'Please wait a moment before submitting another score.'; end if;
 insert into public.swipe_scores(player_name,score,mode,difficulty,user_id,replay_run_id)
   values(v_username,v_score,v_run.mode,v_run.difficulty,v_uid,p_run_id) returning id into v_score_id;
 v_ranked:=public.swipe_record_game(v_score);
 return coalesce(v_ranked,'{}'::jsonb)||jsonb_build_object('leaderboard_enabled',true,'score_id',v_score_id,'score',v_score);
end
$function$;

create or replace function public.swiper_get_score_replay(p_score_id bigint)
returns jsonb language plpgsql security definer set search_path=''
as $function$
declare v_run uuid; v_result jsonb;
begin
 select s.replay_run_id into v_run from public.swipe_scores s where s.id=p_score_id;
 if v_run is null then raise exception 'Replay is not available for this score.'; end if;
 select jsonb_build_object('score_id',p_score_id,
   'events',coalesce(jsonb_agg(jsonb_build_object('t',e.elapsed_ms,'lane',e.lane) order by e.elapsed_ms,e.id),'[]'::jsonb))
 into v_result from public.swiper_score_run_events e where e.run_id=v_run;
 return coalesce(v_result,jsonb_build_object('score_id',p_score_id,'events','[]'::jsonb));
end
$function$;
revoke all on function public.swiper_get_score_replay(bigint) from public;
grant execute on function public.swiper_get_score_replay(bigint) to anon,authenticated;
revoke all on function public.swiper_start_score_run(text,text,boolean) from public;
grant execute on function public.swiper_start_score_run(text,text,boolean) to authenticated;

alter table public.swiper_score_run_events
  add column if not exists passed_at_ms integer
  check (passed_at_ms is null or passed_at_ms >= 0);

create index if not exists idx_swiper_score_run_events_passed
  on public.swiper_score_run_events (run_id)
  where event_type = 'spike' and passed_at_ms is not null;

create or replace function public.swiper_record_score_run_obstacle_v2(
  p_run_id uuid, p_lane integer, p_x_pct numeric,
  p_floating boolean default false, p_speed_pct_s numeric default 0
)
returns bigint language plpgsql security definer set search_path to ''
as $function$
declare
  v_uid uuid := auth.uid();
  v_run public.swiper_score_runs%rowtype;
  v_elapsed integer;
  v_event_id bigint;
begin
  if v_uid is null or p_run_id is null or p_lane not in (0,1)
     or p_x_pct is null or p_x_pct < 0 or p_x_pct > 150
     or p_speed_pct_s is null or p_speed_pct_s < 0 or p_speed_pct_s > 200 then
    raise exception 'Invalid replay obstacle.' using errcode='22023';
  end if;
  select * into v_run from public.swiper_score_runs
   where id=p_run_id and user_id=v_uid for update;
  if not found or v_run.status<>'active' or v_run.paused_at is not null then
    raise exception 'Active score run not found.' using errcode='42501';
  end if;
  v_elapsed:=greatest(0,floor(extract(epoch from(clock_timestamp()-v_run.started_at))*1000)::integer-v_run.paused_seconds*1000);
  if v_elapsed>21600000 then raise exception 'Run exceeded maximum duration.'; end if;
  insert into public.swiper_score_run_events
    (run_id,user_id,elapsed_ms,lane,event_type,x_pct,floating,speed_pct_s)
  values(p_run_id,v_uid,v_elapsed,p_lane,'spike',p_x_pct,p_floating,p_speed_pct_s)
  returning id into v_event_id;
  return v_event_id;
end;
$function$;

create or replace function public.swiper_record_score_run_pass(p_run_id uuid,p_event_id bigint)
returns boolean language plpgsql security definer set search_path to ''
as $function$
declare
  v_uid uuid:=auth.uid();
  v_run public.swiper_score_runs%rowtype;
  v_event public.swiper_score_run_events%rowtype;
  v_elapsed integer;
  v_expected_pass_ms integer;
  v_lane integer;
begin
  if v_uid is null or p_run_id is null or p_event_id is null then
    raise exception 'Invalid obstacle pass.' using errcode='22023';
  end if;
  select * into v_run from public.swiper_score_runs
   where id=p_run_id and user_id=v_uid for update;
  if not found or v_run.status<>'active' or v_run.paused_at is not null then
    raise exception 'Active score run not found.' using errcode='42501';
  end if;
  select * into v_event from public.swiper_score_run_events
   where id=p_event_id and run_id=p_run_id and user_id=v_uid and event_type='spike'
   for update;
  if not found then raise exception 'Obstacle event not found.' using errcode='22023'; end if;
  if v_event.passed_at_ms is not null then return true; end if;

  v_elapsed:=greatest(0,floor(extract(epoch from(clock_timestamp()-v_run.started_at))*1000)::integer-v_run.paused_seconds*1000);
  v_expected_pass_ms:=v_event.elapsed_ms+ceil(
    greatest(0::numeric,coalesce(v_event.x_pct,103.2)-16.6)
    /greatest(coalesce(v_event.speed_pct_s,35),1)*1000
  )::integer;

  if v_elapsed<greatest(v_event.elapsed_ms+200,v_expected_pass_ms-1800)
     or v_elapsed>v_expected_pass_ms+5000 then
    raise exception 'Obstacle pass timing could not be verified.' using errcode='55000';
  end if;

  select e.lane into v_lane
  from public.swiper_score_run_events e
  where e.run_id=p_run_id and e.user_id=v_uid
    and e.event_type='lane' and e.elapsed_ms<=v_expected_pass_ms
  order by e.elapsed_ms desc,e.id desc limit 1;

  if coalesce(v_lane,0)=v_event.lane then
    raise exception 'Obstacle was not cleared in the recorded lane.' using errcode='55000';
  end if;

  update public.swiper_score_run_events
  set passed_at_ms=v_elapsed
  where id=p_event_id and passed_at_ms is null;
  return true;
end;
$function$;

revoke all on function public.swiper_record_score_run_obstacle_v2(uuid,integer,numeric,boolean,numeric) from public,anon;
grant execute on function public.swiper_record_score_run_obstacle_v2(uuid,integer,numeric,boolean,numeric) to authenticated;
revoke all on function public.swiper_record_score_run_pass(uuid,bigint) from public,anon;
grant execute on function public.swiper_record_score_run_pass(uuid,bigint) to authenticated;

create or replace function public.swipe_submit_score(p_run_id uuid)
returns jsonb language plpgsql security definer set search_path to ''
as $function$
declare
  v_uid uuid:=auth.uid();
  v_run public.swiper_score_runs%rowtype;
  v_username text;
  v_score integer;
  v_score_id bigint;
  v_ranked jsonb;
  v_anonymous boolean;
  v_elapsed integer;
  v_required_inputs integer;
  v_passed_obstacles integer:=0;
begin
  if v_uid is null then raise exception 'Sign in with a registered Swiper account to submit scores.' using errcode='42501'; end if;
  select coalesce(is_anonymous,true) into v_anonymous from auth.users where id=v_uid;
  if coalesce(v_anonymous,true) then raise exception 'Guest scores are not eligible for the leaderboard.' using errcode='42501'; end if;

  select * into v_run from public.swiper_score_runs
   where id=p_run_id and user_id=v_uid for update;
  if not found or v_run.status<>'active' then raise exception 'This run is invalid, expired, or already submitted.' using errcode='42501'; end if;
  if v_run.paused_at is not null then raise exception 'Resume your run before submitting it.'; end if;

  v_elapsed:=ceil(extract(epoch from(clock_timestamp()-v_run.started_at))-v_run.paused_seconds-2)::integer;
  if v_elapsed<1 then raise exception 'Finish at least one second of gameplay before submitting.'; end if;
  if v_elapsed>21600 then raise exception 'This run exceeded the maximum allowed duration.'; end if;
  v_required_inputs:=greatest(1,ceil(v_elapsed::numeric/20)::integer);
  if v_run.input_count<v_required_inputs then raise exception 'This run is missing required lane-change activity.'; end if;

  select count(*)::integer into v_passed_obstacles
  from public.swiper_score_run_events e
  where e.run_id=p_run_id and e.user_id=v_uid
    and e.event_type='spike' and e.passed_at_ms is not null;

  v_score:=least(1000000,greatest(0,v_elapsed)+greatest(0,v_passed_obstacles));

  select p.username into v_username from public.swipe_profiles p
  where p.id=v_uid and coalesce(p.is_deleted,false)=false
    and (not coalesce(p.is_banned,false) or (p.banned_until is not null and p.banned_until<=now()))
  for update;
  if not found or nullif(btrim(v_username),'') is null then raise exception 'Your Swiper profile cannot submit scores.' using errcode='42501'; end if;

  update public.swiper_score_runs set status='completed',score=v_score,completed_at=clock_timestamp() where id=p_run_id;
  if not v_run.leaderboard_enabled then
    return jsonb_build_object('leaderboard_enabled',false,'score',v_score,'recorded',true);
  end if;

  if exists(select 1 from public.swipe_scores s where s.user_id=v_uid and s.created_at>clock_timestamp()-interval '2 seconds') then
    raise exception 'Please wait a moment before submitting another score.';
  end if;

  insert into public.swipe_scores(player_name,score,mode,difficulty,user_id,replay_run_id)
  values(v_username,v_score,v_run.mode,v_run.difficulty,v_uid,p_run_id)
  returning id into v_score_id;
  v_ranked:=public.swipe_record_game(v_score);
  return coalesce(v_ranked,'{}'::jsonb)||jsonb_build_object('leaderboard_enabled',true,'score_id',v_score_id,'score',v_score);
end;
$function$;
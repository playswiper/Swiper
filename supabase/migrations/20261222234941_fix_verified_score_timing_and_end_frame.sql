create or replace function public.swiper_record_score_run_move(
  p_run_id uuid,
  p_lane integer,
  p_client_elapsed_ms integer default null,
  p_client_event_id uuid default null,
  p_transition_ms integer default 115
)
returns integer
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_uid uuid := auth.uid();
  v_run public.swiper_score_runs%rowtype;
  v_count integer;
  v_server_elapsed integer;
  v_event_elapsed integer;
  v_existing_id bigint;
begin
  if v_uid is null then
    raise exception 'Sign in required.' using errcode='42501';
  end if;
  if p_run_id is null or p_lane not in (0,1) then
    raise exception 'Invalid lane event.' using errcode='22023';
  end if;
  if exists(
    select 1 from auth.users u
    where u.id=v_uid and coalesce(u.is_anonymous,true)
  ) then
    raise exception 'Guest runs cannot publish Practice replays.' using errcode='42501';
  end if;

  select * into v_run
  from public.swiper_score_runs
  where id=p_run_id and user_id=v_uid
  for update;

  if not found or v_run.status<>'active' then
    raise exception 'This score run is no longer active.' using errcode='42501';
  end if;
  if v_run.paused_at is not null then
    raise exception 'Resume your run before moving.';
  end if;

  if p_client_event_id is not null then
    select id into v_existing_id
    from public.swiper_score_run_events
    where run_id=p_run_id
      and user_id=v_uid
      and client_event_id=p_client_event_id;
    if found then return v_run.input_count; end if;
  end if;

  if v_run.last_lane is not distinct from p_lane then
    return v_run.input_count;
  end if;

  if v_run.last_input_at is not null
     and clock_timestamp()-v_run.last_input_at<interval '120 milliseconds' then
    raise exception 'Please slow down your lane changes.' using errcode='55000';
  end if;

  v_server_elapsed:=greatest(
    0,
    floor(extract(epoch from(clock_timestamp()-v_run.started_at))*1000)::integer
      - v_run.paused_seconds*1000
  );

  if p_client_elapsed_ms is not null and (
    p_client_elapsed_ms<0
    or p_client_elapsed_ms>21600000
    or abs(p_client_elapsed_ms-v_server_elapsed)>1000
  ) then
    raise exception 'Lane event timing could not be verified.' using errcode='55000';
  end if;

  -- Preserve the input's validated event time, not the later time at which a
  -- queued network request happens to reach Postgres. Never allow a future time.
  v_event_elapsed:=least(
    v_server_elapsed,
    coalesce(p_client_elapsed_ms,v_server_elapsed)
  );

  update public.swiper_score_runs
  set input_count=input_count+1,
      last_lane=p_lane,
      last_input_at=clock_timestamp()
  where id=p_run_id
  returning input_count into v_count;

  insert into public.swiper_score_run_events
    (run_id,user_id,elapsed_ms,lane,event_type,client_event_id,transition_ms)
  values
    (p_run_id,v_uid,v_event_elapsed,p_lane,'lane',p_client_event_id,
     case when p_transition_ms in (0,58,115) then p_transition_ms else 115 end);

  return v_count;
end;
$function$;

create or replace function public.swipe_submit_score(p_run_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_uid uuid := auth.uid();
  v_run public.swiper_score_runs%rowtype;
  v_username text;
  v_score integer;
  v_score_id bigint;
  v_ranked jsonb;
  v_anonymous boolean;
  v_elapsed integer;
  v_terminal_elapsed_ms integer;
  v_required_inputs integer;
  v_passed_obstacles integer := 0;
begin
  if v_uid is null then
    raise exception 'Sign in with a registered Swiper account to submit scores.' using errcode='42501';
  end if;

  select coalesce(is_anonymous,true) into v_anonymous
  from auth.users where id=v_uid;

  if coalesce(v_anonymous,true) then
    raise exception 'Guest scores are not eligible for the leaderboard.' using errcode='42501';
  end if;

  select * into v_run
  from public.swiper_score_runs
  where id=p_run_id and user_id=v_uid
  for update;

  if not found or v_run.status<>'active' then
    raise exception 'This run is invalid, expired, or already submitted.' using errcode='42501';
  end if;

  if v_run.paused_at is not null then
    raise exception 'Resume your run before submitting it.';
  end if;

  -- Use the final server-stored replay frame when available. This freezes the
  -- leaderboard timer at the actual game-over frame instead of including time
  -- spent flushing replay/pass requests after the player has died.
  if v_run.leaderboard_enabled and v_run.mode in ('practice','bot') then
    select max(f.elapsed_ms)
      into v_terminal_elapsed_ms
    from public.swiper_score_run_frames f
    where f.run_id=p_run_id
      and f.user_id=v_uid
      and f.event_type in ('frame','death');
  end if;

  if v_terminal_elapsed_ms is not null then
    v_elapsed:=floor(greatest(0,v_terminal_elapsed_ms-2000)::numeric/1000)::integer;
  else
    v_elapsed:=ceil(
      extract(epoch from (clock_timestamp()-v_run.started_at))
        - v_run.paused_seconds - 2
    )::integer;
  end if;

  if v_elapsed<1 then
    raise exception 'Finish at least one second of gameplay before submitting.';
  end if;

  if v_elapsed>21600 then
    raise exception 'This run exceeded the maximum allowed duration.';
  end if;

  v_required_inputs:=greatest(1,ceil(v_elapsed::numeric/20)::integer);

  if v_run.input_count<v_required_inputs then
    raise exception 'This run is missing required lane-change activity.';
  end if;

  select count(*)::integer into v_passed_obstacles
  from public.swiper_score_run_events e
  where e.run_id=p_run_id
    and e.user_id=v_uid
    and e.event_type='spike'
    and e.passed_at_ms is not null;

  v_score:=least(
    1000000,
    greatest(0,v_elapsed)+greatest(0,v_passed_obstacles)
  );

  select p.username into v_username
  from public.swipe_profiles p
  where p.id=v_uid
    and coalesce(p.is_deleted,false)=false
    and (
      not coalesce(p.is_banned,false)
      or (p.banned_until is not null and p.banned_until<=now())
    )
  for update;

  if not found or nullif(btrim(v_username),'') is null then
    raise exception 'Your Swiper profile cannot submit scores.' using errcode='42501';
  end if;

  update public.swiper_score_runs
  set status='completed',
      score=v_score,
      completed_at=clock_timestamp()
  where id=p_run_id;

  if not v_run.leaderboard_enabled then
    return jsonb_build_object(
      'leaderboard_enabled',false,
      'score',v_score,
      'recorded',true
    );
  end if;

  if exists(
    select 1 from public.swipe_scores s
    where s.user_id=v_uid
      and s.created_at>clock_timestamp()-interval '2 seconds'
  ) then
    raise exception 'Please wait a moment before submitting another score.';
  end if;

  insert into public.swipe_scores
    (player_name,score,mode,difficulty,user_id,replay_run_id)
  values
    (v_username,v_score,v_run.mode,v_run.difficulty,v_uid,p_run_id)
  returning id into v_score_id;

  v_ranked:=public.swipe_record_game(v_score);

  return coalesce(v_ranked,'{}'::jsonb)
    || jsonb_build_object(
      'leaderboard_enabled',true,
      'score_id',v_score_id,
      'score',v_score
    );
end;
$function$;

revoke all on function public.swiper_record_score_run_move(uuid,integer,integer,uuid,integer) from public,anon,authenticated;
grant execute on function public.swiper_record_score_run_move(uuid,integer,integer,uuid,integer) to authenticated;

revoke all on function public.swipe_submit_score(uuid) from public,anon;
grant execute on function public.swipe_submit_score(uuid) to authenticated;

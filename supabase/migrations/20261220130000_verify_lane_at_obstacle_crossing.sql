-- Tighten solo score replay validation.
-- A pass is only accepted when the server-recorded lane at the obstacle's
-- predicted crossing time was already clear. Do not use the lane at the time
-- the client eventually reports the pass: a late lane change must not
-- retroactively turn a collision into a successful dodge.

drop function if exists public.swiper_record_score_run_pass(uuid,bigint,integer);

create or replace function public.swiper_record_score_run_pass(
  p_run_id uuid,
  p_event_id bigint,
  p_pass_elapsed_ms integer
)
returns boolean
language plpgsql
security definer
set search_path to ''
as $function$
declare
  v_uid uuid:=auth.uid();
  v_run public.swiper_score_runs%rowtype;
  v_event public.swiper_score_run_events%rowtype;
  v_server_elapsed_ms integer;
  v_client_raw_ms integer;
  v_expected_pass_ms integer;
  v_lane_at_crossing integer;
begin
  if v_uid is null or p_run_id is null or p_event_id is null
     or p_pass_elapsed_ms is null or p_pass_elapsed_ms<0 or p_pass_elapsed_ms>21600000 then
    raise exception 'Invalid obstacle pass.' using errcode='22023';
  end if;

  select * into v_run
  from public.swiper_score_runs
  where id=p_run_id and user_id=v_uid
  for update;

  if not found or v_run.status<>'active' or v_run.paused_at is not null then
    raise exception 'Active score run not found.' using errcode='42501';
  end if;

  select * into v_event
  from public.swiper_score_run_events
  where id=p_event_id and run_id=p_run_id and user_id=v_uid and event_type='spike'
  for update;

  if not found then
    raise exception 'Obstacle event not found.' using errcode='22023';
  end if;
  if v_event.passed_at_ms is not null then return true; end if;

  v_server_elapsed_ms:=greatest(
    0,
    floor(extract(epoch from(clock_timestamp()-v_run.started_at))*1000)::integer
      - v_run.paused_seconds*1000
  );
  v_client_raw_ms:=p_pass_elapsed_ms+2000;
  v_expected_pass_ms:=v_event.elapsed_ms+ceil(
    greatest(0::numeric,coalesce(v_event.x_pct,103.2)-16.6)
      /greatest(coalesce(v_event.speed_pct_s,35),1)*1000
  )::integer;

  if abs(v_client_raw_ms-v_server_elapsed_ms)>3500
     or v_client_raw_ms<greatest(v_event.elapsed_ms+200,v_expected_pass_ms-1800)
     or v_client_raw_ms>v_expected_pass_ms+3000 then
    raise exception 'Obstacle pass timing could not be verified.' using errcode='55000';
  end if;

  -- Resolve the lane from the immutable, server-timestamped replay timeline
  -- at the predicted collision-crossing moment. A later input cannot rescue
  -- an obstacle after it has already crossed the player.
  select e.lane into v_lane_at_crossing
  from public.swiper_score_run_events e
  where e.run_id=p_run_id
    and e.user_id=v_uid
    and e.event_type='lane'
    and e.elapsed_ms<=v_expected_pass_ms
  order by e.elapsed_ms desc,e.id desc
  limit 1;

  if coalesce(v_lane_at_crossing,0)=v_event.lane then
    raise exception 'Obstacle was not cleared in the recorded lane.' using errcode='55000';
  end if;

  update public.swiper_score_run_events
  set passed_at_ms=p_pass_elapsed_ms
  where id=p_event_id and passed_at_ms is null;

  return true;
end;
$function$;

revoke all on function public.swiper_record_score_run_pass(uuid,bigint,integer) from public,anon;
grant execute on function public.swiper_record_score_run_pass(uuid,bigint,integer) to authenticated;

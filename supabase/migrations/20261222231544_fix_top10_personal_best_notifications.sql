create or replace function public.swiper_claim_top10_notification(
  p_score_id bigint,
  p_user_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_score public.swipe_scores%rowtype;
  v_current_rank integer;
  v_current_best_id bigint;
  v_request_count integer;
  v_event_id bigint;
  v_event_status text;
  v_event_updated timestamptz;
begin
  if coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role', '') <> 'service_role' then
    raise exception 'Service role required' using errcode = '42501';
  end if;

  if p_score_id is null or p_user_id is null then
    return jsonb_build_object('notify', false, 'reason', 'invalid_input');
  end if;

  select *
    into v_score
  from public.swipe_scores
  where id = p_score_id
    and user_id = p_user_id;

  if not found then
    return jsonb_build_object('notify', false, 'reason', 'score_not_owned');
  end if;

  if v_score.mode::text not in ('practice', 'bot', 'quick') then
    return jsonb_build_object('notify', false, 'reason', 'unsupported_mode');
  end if;

  -- Serialize claims per board so concurrent submissions cannot race the rank check.
  perform pg_advisory_xact_lock(
    hashtextextended('swiper-top10:' || v_score.mode::text, 0)
  );

  insert into public.swiper_top10_notification_rate_limits
    (user_id, window_started_at, request_count)
  values
    (p_user_id, now(), 1)
  on conflict (user_id) do update
    set request_count = case
      when public.swiper_top10_notification_rate_limits.window_started_at < now() - interval '1 minute' then 1
      else public.swiper_top10_notification_rate_limits.request_count + 1
    end,
    window_started_at = case
      when public.swiper_top10_notification_rate_limits.window_started_at < now() - interval '1 minute' then now()
      else public.swiper_top10_notification_rate_limits.window_started_at
    end
  returning request_count into v_request_count;

  if v_request_count > 12 then
    return jsonb_build_object('notify', false, 'reason', 'rate_limited');
  end if;

  with best as (
    select distinct on (s.user_id)
      s.id,
      s.user_id,
      s.score,
      s.player_name
    from public.swipe_scores s
    where s.mode::text = v_score.mode::text
    order by
      s.user_id,
      s.score desc,
      s.player_name collate "C" asc,
      s.id asc
  ),
  ranked as (
    select
      b.id,
      b.user_id,
      row_number() over (
        order by
          b.score desc,
          b.player_name collate "C" asc,
          b.user_id
      ) as rank
    from best b
  )
  select r.id, r.rank
    into v_current_best_id, v_current_rank
  from ranked r
  where r.user_id = p_user_id;

  -- A new personal best that currently places this player in positions 1–10
  -- qualifies even when the player was already inside the Top 10 before.
  if v_current_best_id is distinct from p_score_id
     or v_current_rank is null
     or v_current_rank > 10 then
    return jsonb_build_object('notify', false, 'reason', 'no_new_top10_entry');
  end if;

  insert into public.swiper_top10_notification_events
    (score_id, board_mode, user_id, player_name, score, rank, status, updated_at)
  values
    (p_score_id, v_score.mode::text, p_user_id, v_score.player_name, v_score.score, v_current_rank, 'pending', now())
  on conflict (score_id, board_mode) do nothing
  returning id into v_event_id;

  if v_event_id is null then
    select id, status, updated_at
      into v_event_id, v_event_status, v_event_updated
    from public.swiper_top10_notification_events
    where score_id = p_score_id
      and board_mode = v_score.mode::text
    for update;

    if v_event_status is distinct from 'failed'
       and not (
         v_event_status = 'pending'
         and v_event_updated < now() - interval '5 minutes'
       ) then
      return jsonb_build_object('notify', false, 'reason', 'already_processed');
    end if;

    update public.swiper_top10_notification_events
    set status = 'pending',
        delivery_error = null,
        updated_at = now()
    where id = v_event_id;
  end if;

  return jsonb_build_object(
    'notify', true,
    'event_id', v_event_id,
    'rank', v_current_rank,
    'mode', v_score.mode::text,
    'player_name', v_score.player_name,
    'score', v_score.score
  );
end;
$function$;

revoke all on function public.swiper_claim_top10_notification(bigint, uuid) from public, anon, authenticated;
grant execute on function public.swiper_claim_top10_notification(bigint, uuid) to service_role;

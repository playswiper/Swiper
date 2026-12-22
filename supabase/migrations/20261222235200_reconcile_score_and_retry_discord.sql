create or replace function public.swiper_get_my_pending_discord_notifications()
returns table(
  score_id bigint,
  retry_score boolean,
  retry_top10 boolean
)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_uid uuid := auth.uid();
begin
  if v_uid is null then
    raise exception 'Sign in required.' using errcode='42501';
  end if;

  if exists(
    select 1 from auth.users u
    where u.id=v_uid and coalesce(u.is_anonymous,true)
  ) then
    return;
  end if;

  return query
  with score_events as (
    select e.score_id,e.status,e.updated_at
    from public.swiper_score_notification_events e
    where e.user_id=v_uid
  ),
  top_events as (
    select e.score_id,e.status,e.updated_at
    from public.swiper_top10_notification_events e
    where e.user_id=v_uid
  )
  select
    coalesce(s.score_id,t.score_id) as score_id,
    coalesce(
      s.status='failed'
      or (s.status='pending' and s.updated_at<now()-interval '5 minutes'),
      false
    ) as retry_score,
    coalesce(
      t.status='failed'
      or (t.status='pending' and t.updated_at<now()-interval '5 minutes'),
      false
    ) as retry_top10
  from score_events s
  full outer join top_events t on t.score_id=s.score_id
  where
    s.status='failed'
    or (s.status='pending' and s.updated_at<now()-interval '5 minutes')
    or t.status='failed'
    or (t.status='pending' and t.updated_at<now()-interval '5 minutes')
  order by greatest(
    coalesce(s.updated_at,'-infinity'::timestamptz),
    coalesce(t.updated_at,'-infinity'::timestamptz)
  ) desc
  limit 5;
end;
$function$;

revoke all on function public.swiper_get_my_pending_discord_notifications() from public,anon;
grant execute on function public.swiper_get_my_pending_discord_notifications() to authenticated;

do $data_fix$
begin
  update public.swipe_scores
  set score=166
  where id=710
    and user_id='50bfb289-451d-4471-a7ee-665cde8ac7fb'::uuid
    and mode='practice'
    and score=145;

  if not found then
    raise exception 'Expected leaderboard score 710 to be 145 before correction.';
  end if;

  update public.swiper_score_runs
  set score=166
  where id='d8f65eed-3d15-443a-bf73-610e03cd93b6'::uuid
    and user_id='50bfb289-451d-4471-a7ee-665cde8ac7fb'::uuid
    and status='completed';

  update public.swiper_score_notification_events
  set score=166,
      status='failed',
      delivery_error='Corrected from 145 to 166 to match the verified end-of-run score; retry queued.',
      delivered_at=null,
      updated_at=now()
  where score_id=710
    and user_id='50bfb289-451d-4471-a7ee-665cde8ac7fb'::uuid;

  insert into public.swiper_top10_notification_events
    (score_id,board_mode,user_id,player_name,score,rank,status,delivery_error,updated_at)
  values
    (710,'practice','50bfb289-451d-4471-a7ee-665cde8ac7fb'::uuid,'Dad',166,1,'failed',
     'Corrected score 166 is rank #1; retry queued for Discord delivery.',now())
  on conflict (score_id,board_mode) do update
  set user_id=excluded.user_id,
      player_name=excluded.player_name,
      score=excluded.score,
      rank=excluded.rank,
      status='failed',
      delivery_error=excluded.delivery_error,
      delivered_at=null,
      updated_at=now();
end;
$data_fix$;

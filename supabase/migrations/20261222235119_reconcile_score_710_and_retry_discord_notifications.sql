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

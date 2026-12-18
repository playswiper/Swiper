-- Remove one exact duplicate index and cover auth.users foreign keys.
drop index if exists public.swiper_score_run_events_run_time_idx;

create index if not exists swiper_match_replay_events_user_id_idx
  on public.swiper_match_replay_events (user_id);

create index if not exists swiper_score_run_events_user_id_idx
  on public.swiper_score_run_events (user_id);

create index if not exists swiper_score_run_frames_user_id_idx
  on public.swiper_score_run_frames (user_id);

-- Anonymous Auth users have the authenticated Postgres role.
-- Keep title catalog readable by registered accounts, not anonymous sessions.
alter policy swipe_titles_read_all
  on public.swipe_titles
  to authenticated
  using (
    (select auth.uid()) is not null
    and coalesce(((select auth.jwt()) ->> 'is_anonymous')::boolean, false) = false
  );

do $$
declare
  v_duplicate_count integer;
  v_missing_fk_indexes integer;
begin
  select count(*) into v_duplicate_count
  from pg_index a
  join pg_index b on a.indrelid=b.indrelid and a.indexrelid<>b.indexrelid
  where a.indrelid='public.swiper_score_run_events'::regclass
    and a.indisvalid and b.indisvalid
    and pg_get_indexdef(a.indexrelid)=pg_get_indexdef(b.indexrelid);
  if v_duplicate_count <> 0 then
    raise exception 'Duplicate swiper_score_run_events indexes remain';
  end if;

  select count(*) into v_missing_fk_indexes
  from (values
    ('public.swiper_match_replay_events'::regclass,'swiper_match_replay_events_user_id_idx'),
    ('public.swiper_score_run_events'::regclass,'swiper_score_run_events_user_id_idx'),
    ('public.swiper_score_run_frames'::regclass,'swiper_score_run_frames_user_id_idx')
  ) as expected(table_oid,index_name)
  where not exists (
    select 1 from pg_class i join pg_index x on x.indexrelid=i.oid
    where i.relname=expected.index_name and x.indrelid=expected.table_oid and x.indisvalid
  );
  if v_missing_fk_indexes <> 0 then
    raise exception 'One or more auth.users foreign-key indexes are missing';
  end if;
end
$$;

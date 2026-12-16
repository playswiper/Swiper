-- Anonymous Supabase Auth users inherit the authenticated Postgres role.
-- Reports are intended for registered accounts only; keep ownership checks as well.
drop policy if exists swipe_reports_insert_self on public.swipe_reports;
create policy swipe_reports_insert_self
on public.swipe_reports
for insert
to authenticated
with check (
  reporter_id = (select auth.uid())
  and coalesce(((select auth.jwt()) ->> 'is_anonymous')::boolean, false) = false
);

drop policy if exists swipe_reports_read_own on public.swipe_reports;
create policy swipe_reports_read_own
on public.swipe_reports
for select
to authenticated
using (
  reporter_id = (select auth.uid())
  and coalesce(((select auth.jwt()) ->> 'is_anonymous')::boolean, false) = false
);

-- Fail the migration if either policy is missing the anonymous-session guard.
do $$
begin
  if not exists (
    select 1
    from pg_policies
    where schemaname = 'public'
      and tablename = 'swipe_reports'
      and policyname = 'swipe_reports_insert_self'
      and with_check ilike '%is_anonymous%'
  ) then
    raise exception 'swipe_reports insert policy missing anonymous-session guard';
  end if;

  if not exists (
    select 1
    from pg_policies
    where schemaname = 'public'
      and tablename = 'swipe_reports'
      and policyname = 'swipe_reports_read_own'
      and qual ilike '%is_anonymous%'
  ) then
    raise exception 'swipe_reports read policy missing anonymous-session guard';
  end if;
end
$$;

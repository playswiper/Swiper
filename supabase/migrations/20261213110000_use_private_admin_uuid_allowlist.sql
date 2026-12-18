-- Replace email-claim-based admin checks with a private UUID allowlist.
-- The allowlist is seeded from the current administrator account, but the
-- email is not used for authorization after this migration.

create table if not exists private.swiper_admin_allowlist (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

alter table private.swiper_admin_allowlist enable row level security;
revoke all privileges on table private.swiper_admin_allowlist from public, anon, authenticated;

insert into private.swiper_admin_allowlist(user_id)
select id
from auth.users
where lower(email) = lower('mystarsnight@gmail.com')
on conflict (user_id) do nothing;

do $$
begin
  if not exists (
    select 1
    from private.swiper_admin_allowlist a
    join auth.users u on u.id = a.user_id
    where lower(u.email) = lower('mystarsnight@gmail.com')
  ) then
    raise exception 'Swiper administrator account was not found; refusing to replace admin authorization.';
  end if;
end
$$;

create or replace function private.is_swiper_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select
    auth.uid() is not null
    and not coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false)
    and exists (
      select 1
      from private.swiper_admin_allowlist a
      where a.user_id = auth.uid()
    );
$function$;

revoke all on function private.is_swiper_admin() from public, anon, authenticated;
grant usage on schema private to authenticated;
grant execute on function private.is_swiper_admin() to authenticated;

do $$
declare
  v record;
  v_definition text;
  v_updated text;
begin
  for v in
    select p.oid, p.proname
    from pg_proc p
    join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'public'
      and p.oid in (
        'public.swipe_admin_moderate_uuid(uuid,boolean,boolean,integer)'::regprocedure,
        'public.swipe_admin_search_uuid(uuid)'::regprocedure,
        'public.swipe_moderate_player(text,boolean,boolean,integer)'::regprocedure,
        'public.swipe_protect_verified_flag()'::regprocedure,
        'public.swipe_set_verified(text,boolean)'::regprocedure
      )
  loop
    v_definition := pg_get_functiondef(v.oid);
    v_updated := replace(
      v_definition,
      'lower(coalesce(auth.jwt()->>''email'','''')) <> ''mystarsnight@gmail.com''',
      'not private.is_swiper_admin()'
    );
    v_updated := replace(
      v_updated,
      'lower(coalesce((select auth.jwt()) ->> ''email'', '''')) <> ''mystarsnight@gmail.com''',
      'not private.is_swiper_admin()'
    );
    v_updated := replace(
      v_updated,
      'lower(coalesce((select auth.jwt()) ->> ''email'', '''')) = ''mystarsnight@gmail.com''',
      'private.is_swiper_admin()'
    );
    if v_updated = v_definition then
      raise exception 'Expected administrator email check was not found in function %; refusing partial migration.', v.proname;
    end if;
    execute v_updated;
  end loop;
end
$$;

alter policy swipe_titles_admin_insert
on public.swipe_titles
with check (
  private.is_swiper_admin()
  and created_by = (select auth.uid())
);

alter policy swipe_user_titles_admin_award
on public.swipe_user_titles
with check (
  private.is_swiper_admin()
  and awarded_by = (select auth.uid())
);

alter policy swipe_user_titles_admin_delete
on public.swipe_user_titles
using (private.is_swiper_admin());

alter policy swipe_user_titles_admin_update
on public.swipe_user_titles
using (private.is_swiper_admin())
with check (private.is_swiper_admin());

alter policy swipe_user_titles_read_self_or_admin
on public.swipe_user_titles
using (
  (
    user_id = (select auth.uid())
    or private.is_swiper_admin()
  )
  and coalesce(((select auth.jwt()) ->> 'is_anonymous')::boolean, false) = false
);

alter policy "Admin deletes announcements"
on public.swiper_admin_announcements
using (private.is_swiper_admin());

alter policy "Admin publishes announcements"
on public.swiper_admin_announcements
with check (
  private.is_swiper_admin()
  and expires_at <= created_at + interval '11 seconds'
  and expires_at > created_at
);

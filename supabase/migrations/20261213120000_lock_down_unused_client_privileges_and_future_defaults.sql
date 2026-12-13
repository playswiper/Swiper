-- Remove client privileges that have no matching RLS policy or frontend use.
-- Keep the read/insert/delete paths that the live Swiper client actually uses.

revoke update, truncate, references, trigger
on table public.swiper_global_chat_messages
from anon, authenticated;

revoke update, delete, truncate, references, trigger
on table public.swipe_reports
from authenticated;

revoke update, truncate, references, trigger
on table public.swiper_admin_announcements
from authenticated;

revoke insert, update, delete, truncate, references, trigger
on table public.swiper_known_outages
from anon, authenticated;

-- New objects created by either migration owner must not automatically become
-- browser APIs. New client-facing tables/RPCs must receive explicit grants.
alter default privileges for role supabase_admin in schema public
  revoke all on tables from anon, authenticated;
alter default privileges for role supabase_admin in schema public
  revoke all on sequences from anon, authenticated;
alter default privileges for role supabase_admin in schema public
  revoke all on functions from anon, authenticated;

alter default privileges for role postgres in schema public
  revoke all on tables from anon, authenticated;
alter default privileges for role postgres in schema public
  revoke all on sequences from anon, authenticated;
alter default privileges for role postgres in schema public
  revoke all on functions from anon, authenticated;

-- Fail the migration if the intended least-privilege grants did not take effect.
do $$
begin
  if has_table_privilege('authenticated', 'public.swipe_reports', 'UPDATE')
     or has_table_privilege('authenticated', 'public.swipe_reports', 'DELETE') then
    raise exception 'swipe_reports still has unnecessary client write privileges';
  end if;

  if has_table_privilege('anon', 'public.swiper_known_outages', 'INSERT')
     or has_table_privilege('authenticated', 'public.swiper_known_outages', 'UPDATE')
     or has_table_privilege('authenticated', 'public.swiper_known_outages', 'DELETE') then
    raise exception 'swiper_known_outages still has client write privileges';
  end if;

  if has_table_privilege('authenticated', 'public.swiper_global_chat_messages', 'UPDATE') then
    raise exception 'swiper_global_chat_messages still grants direct UPDATE';
  end if;

  if has_table_privilege('authenticated', 'public.swiper_admin_announcements', 'UPDATE') then
    raise exception 'swiper_admin_announcements still grants direct UPDATE';
  end if;
end
$$;

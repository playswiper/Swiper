-- Restrict lobby, tournament, and personal inventory access to real accounts.
-- Supabase anonymous Auth users inherit the authenticated Postgres role, so
-- role targeting alone does not distinguish them from registered accounts.

alter policy "Rooms readable"
on public.swipe_rooms
to authenticated
using (
  coalesce(((select auth.jwt()) ->> 'is_anonymous')::boolean, false) = false
);

alter policy "Signed-in users create rooms"
on public.swipe_rooms
to authenticated
with check (
  coalesce(((select auth.jwt()) ->> 'is_anonymous')::boolean, false) = false
  and status = 'waiting'
  and max_players >= 2
  and max_players <= 8
);

alter policy swipe_tournaments_read_all
on public.swipe_tournaments
to authenticated
using (
  coalesce(((select auth.jwt()) ->> 'is_anonymous')::boolean, false) = false
);

alter policy "Users can read their own shop inventory"
on public.swiper_shop_inventory
to authenticated
using (
  (select auth.uid()) = user_id
  and coalesce(((select auth.jwt()) ->> 'is_anonymous')::boolean, false) = false
);

-- Cron metadata is an internal scheduler surface and does not need browser-role access.
revoke all privileges on table cron.job, cron.job_run_details
from public, anon, authenticated;

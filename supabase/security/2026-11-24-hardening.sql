-- Swiper production security hardening
-- Applied to Supabase project upghyzhawctughyojwpo on 2026-11-24.
-- Re-runnable: CREATE OR REPLACE, IF EXISTS, and REVOKE/GRANT are intentional.

-- 1) Keep sensitive profile fields out of normal client SELECT queries.
revoke select on table public.swipe_profiles from authenticated;
grant select (
  id, username, created_at, avatar_color, avatar_shape,
  avatar_explosion_color, avatar_accent_color, display_name,
  avatar_image_url, games_played, rank_name, tournament_crowns,
  is_verified, avatar_trail, avatar_preset, equipped_emoji
) on table public.swipe_profiles to authenticated;

-- Client writes are column-scoped too. Server-owned moderation, score, reward,
-- verification, and preset-avatar fields cannot be set through table REST writes.
revoke insert, update, delete on table public.swipe_profiles from public, anon, authenticated;
grant insert (id, username, avatar_color, avatar_shape)
on table public.swipe_profiles to authenticated;
grant update (
 display_name, avatar_image_url, avatar_color, avatar_shape,
 avatar_accent_color, avatar_explosion_color, chat_rules_accepted_at
) on table public.swipe_profiles to authenticated;

create or replace function public.swipe_my_profile_private_state()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $function$
declare
  v_uid uuid := auth.uid();
  v_state jsonb;
begin
  if v_uid is null then
    raise exception 'Sign in to read your private profile settings.';
  end if;

  select jsonb_build_object(
    'is_banned', p.is_banned,
    'banned_until', p.banned_until,
    'moderation_message', p.moderation_message,
    'login_message_setting', p.login_message_setting,
    'tomato_unlocked_setting', p.tomato_unlocked_setting,
    'avatar_tomato_setting', p.avatar_tomato_setting,
    'chat_rules_accepted_at', p.chat_rules_accepted_at
  )
  into v_state
  from public.swipe_profiles p
  where p.id = v_uid;

  if v_state is null then
    raise exception 'Your Swiper profile was not found.';
  end if;
  return v_state;
end;
$function$;

-- A thin wrapper must not add another SECURITY DEFINER privilege boundary.
alter function public.swiper_shop_open_crate(uuid) security invoker;

-- 2) Radio writes are server-only. Browser clients can read public station data,
--    but cannot inject tracks, queue entries, skip votes, or mutate station state.
revoke insert, update, delete on table public.radio_queue from public, anon, authenticated;
grant insert, update, delete on table public.radio_queue to service_role;
drop policy if exists "Players can request library tracks" on public.radio_queue;

revoke insert, update, delete on table public.radio_station from public, anon, authenticated;
grant insert, update, delete on table public.radio_station to service_role;

revoke insert, update, delete on table public.radio_tracks from public, anon, authenticated;
grant insert, update, delete on table public.radio_tracks to service_role;

revoke insert, update, delete on table public.radio_skip_votes from public, anon, authenticated;
grant insert on table public.radio_skip_votes to service_role;
drop policy if exists "Players can cast one skip vote per track" on public.radio_skip_votes;

revoke all on function public.radio_register_audius_track(text,text,text,text,integer) from public, anon, authenticated;
grant execute on function public.radio_register_audius_track(text,text,text,text,integer) to service_role;

revoke all on function public.radio_switch_to_audius(uuid) from public, anon, authenticated;
grant execute on function public.radio_switch_to_audius(uuid) to service_role;

revoke all on function public.radio_skip_if_voted(uuid) from public, anon, authenticated;
grant execute on function public.radio_skip_if_voted(uuid) to service_role;

revoke all on function public.radio_advance_station(uuid) from public, anon, authenticated;
grant execute on function public.radio_advance_station(uuid) to service_role;

-- 3) Remove privileges that bypass row-level security or are not needed by clients.
--    RLS does not protect TRUNCATE. Clients must never have TRUNCATE, REFERENCES,
--    or TRIGGER privileges on exposed public tables.
do $block$
declare
  r record;
begin
  for r in
    select c.oid::regclass as relation_name
    from pg_class c
    join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind in ('r','p')
  loop
    execute format(
      'revoke truncate, references, trigger on table %s from public, anon, authenticated',
      r.relation_name
    );
  end loop;
end;
$block$;

-- 4) Private, hashed login audit. No client role can read or write this table.
create table if not exists private.swiper_auth_login_audit (
  id bigint generated always as identity primary key,
  account_hash text not null check (account_hash ~ '^[a-f0-9]{64}$'),
  ip_hash text not null check (ip_hash ~ '^[a-f0-9]{64}$'),
  outcome text not null check (outcome in ('success','invalid_credentials','unknown_account','rate_limited')),
  attempted_at timestamptz not null default clock_timestamp()
);

create index if not exists swiper_auth_login_audit_attempted_at_idx
  on private.swiper_auth_login_audit (attempted_at desc);
create index if not exists swiper_auth_login_audit_account_attempted_idx
  on private.swiper_auth_login_audit (account_hash, attempted_at desc);

alter table private.swiper_auth_login_audit enable row level security;
revoke all on table private.swiper_auth_login_audit from public, anon, authenticated;
grant usage on schema private to service_role;

create or replace function public.swiper_auth_log_attempt(
  p_account_hash text,
  p_ip_hash text,
  p_outcome text
)
returns void
language plpgsql
security definer
set search_path = ''
as $function$
begin
  if coalesce(current_setting('request.jwt.claim.role', true),'') <> 'service_role' then
    raise exception 'Not authorized.' using errcode='42501';
  end if;
  if p_account_hash is null or p_account_hash !~ '^[a-f0-9]{64}$'
     or p_ip_hash is null or p_ip_hash !~ '^[a-f0-9]{64}$'
     or p_outcome not in ('success','invalid_credentials','unknown_account','rate_limited') then
    raise exception 'Invalid audit event.';
  end if;

  insert into private.swiper_auth_login_audit(account_hash,ip_hash,outcome)
  values(p_account_hash,p_ip_hash,p_outcome);

  if random() < 0.02 then
    delete from private.swiper_auth_login_audit
    where attempted_at < clock_timestamp() - interval '30 days';
  end if;
end;
$function$;

revoke all on function public.swiper_auth_log_attempt(text,text,text) from public, anon, authenticated;
grant execute on function public.swiper_auth_log_attempt(text,text,text) to service_role;

-- 5) Keep the public outage-status RPC as an invoker wrapper. Its aggregate-only
--    implementation lives in the non-exposed private schema.
drop policy if exists swiper_auth_login_audit_service_role_only on private.swiper_auth_login_audit;
create policy swiper_auth_login_audit_service_role_only
on private.swiper_auth_login_audit
for all
to service_role
using (true)
with check (true);

create or replace function private.swiper_status_outage_report_status_internal()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $function$
declare
  v_bucket bigint := floor(extract(epoch from now()) / 7200)::bigint;
  v_key text;
  v_count integer := 0;
  v_start timestamptz;
  v_end timestamptz;
begin
  v_start := to_timestamp(v_bucket * 7200);
  v_end := to_timestamp((v_bucket + 1) * 7200);
  v_key := encode(extensions.digest(lower('Swiper status outage report ' || v_bucket::text), 'sha256'), 'hex');
  select count(distinct r.user_id)::integer into v_count
  from public.swiper_community_issue_reports r
  where r.issue_key = v_key and r.created_at >= v_start and r.created_at < v_end;
  return jsonb_build_object(
    'report_count', v_count, 'threshold', 3,
    'outage_detected', v_count >= 3,
    'window_starts_at', v_start, 'window_ends_at', v_end
  );
end;
$function$;

grant usage on schema private to anon, authenticated;
revoke all on function private.swiper_status_outage_report_status_internal() from public;
grant execute on function private.swiper_status_outage_report_status_internal() to anon, authenticated;

create or replace function public.swiper_status_outage_report_status()
returns jsonb
language sql
stable
security invoker
set search_path = ''
as $function$
  select private.swiper_status_outage_report_status_internal();
$function$;

revoke all on function public.swiper_status_outage_report_status() from public;
grant execute on function public.swiper_status_outage_report_status() to anon, authenticated;

-- 6) Collapse redundant permissive SELECT policies without changing access.
drop policy if exists "Global chat messages are readable by anonymous sessions" on public.swiper_global_chat_messages;
drop policy if exists "Global chat messages are readable by signed-in players" on public.swiper_global_chat_messages;
drop policy if exists "Global chat messages are readable by authenticated sessions" on public.swiper_global_chat_messages;
create policy "Global chat messages are readable by authenticated sessions"
on public.swiper_global_chat_messages
for select
to authenticated
using ((select auth.uid()) is not null);

-- Keep public update-log reads, while moderator write actions remain badge-gated.
drop policy if exists "Moderators manage update logs" on public.swiper_update_logs;
drop policy if exists "Moderators insert update logs" on public.swiper_update_logs;
drop policy if exists "Moderators update update logs" on public.swiper_update_logs;
drop policy if exists "Moderators delete update logs" on public.swiper_update_logs;
create policy "Moderators insert update logs"
on public.swiper_update_logs
for insert
to authenticated
with check (exists (
  select 1 from public.swiper_moderator_badges b
  where b.user_id = (select auth.uid())
));
create policy "Moderators update update logs"
on public.swiper_update_logs
for update
to authenticated
using (exists (
  select 1 from public.swiper_moderator_badges b
  where b.user_id = (select auth.uid())
))
with check (exists (
  select 1 from public.swiper_moderator_badges b
  where b.user_id = (select auth.uid())
));
create policy "Moderators delete update logs"
on public.swiper_update_logs
for delete
to authenticated
using (exists (
  select 1 from public.swiper_moderator_badges b
  where b.user_id = (select auth.uid())
));

-- 7) Evaluate admin JWT claims once per statement in announcement policies.
drop policy if exists "Admin deletes announcements" on public.swiper_admin_announcements;
create policy "Admin deletes announcements"
on public.swiper_admin_announcements
for delete
to authenticated
using (
  (select auth.uid()) is not null
  and coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false)=false
  and lower(coalesce((select auth.jwt())->>'email',''))='mystarsnight@gmail.com'
);

drop policy if exists "Admin publishes announcements" on public.swiper_admin_announcements;
create policy "Admin publishes announcements"
on public.swiper_admin_announcements
for insert
to authenticated
with check (
  (select auth.uid()) is not null
  and coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false)=false
  and lower(coalesce((select auth.jwt())->>'email',''))='mystarsnight@gmail.com'
  and expires_at <= created_at + interval '11 seconds'
  and expires_at > created_at
);

-- 8) Leaderboard scores are computed from an owned, server-timed run ticket.
-- Server-issued run tickets prevent clients from supplying leaderboard scores.
create table if not exists public.swiper_score_runs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  mode text not null check (mode in ('practice','bot')),
  difficulty text,
  started_at timestamptz not null default clock_timestamp(),
  paused_at timestamptz,
  paused_seconds integer not null default 0 check (paused_seconds >= 0),
  status text not null default 'active' check (status in ('active','completed','abandoned')),
  score integer,
  completed_at timestamptz,
  created_at timestamptz not null default now(),
  constraint swiper_score_runs_mode_difficulty_check check (
    (mode='bot' and difficulty is not null and difficulty in ('easy','normal','hard','expert','impossible'))
    or (mode='practice' and difficulty is null)
  )
);
create index if not exists swiper_score_runs_user_status_idx
  on public.swiper_score_runs(user_id,status,started_at desc);
alter table public.swiper_score_runs enable row level security;
revoke all on table public.swiper_score_runs from public,anon,authenticated;
grant all on table public.swiper_score_runs to service_role;
alter table public.swiper_score_runs add column if not exists input_count integer not null default 0 check (input_count>=0), add column if not exists last_lane smallint, add column if not exists last_input_at timestamptz;
drop policy if exists swiper_score_runs_deny_client_access on public.swiper_score_runs;
create policy swiper_score_runs_deny_client_access
on public.swiper_score_runs for all to anon,authenticated
using (false) with check (false);

drop policy if exists "Registered players submit practice and bot scores" on public.swipe_scores;
revoke insert,update,delete on table public.swipe_scores from public,anon,authenticated;
drop trigger if exists swiper_shop_award_score_coins on public.swipe_scores;
drop function if exists private.award_swiper_shop_coins_for_score();

create or replace function public.swiper_start_score_run(p_mode text,p_difficulty text default null)
returns uuid
language plpgsql
security definer
set search_path=''
as $function$
declare
  v_uid uuid:=auth.uid();
  v_run uuid;
  v_anonymous boolean;
begin
  if v_uid is null then
    raise exception 'Sign in with a registered account to submit scores.' using errcode='42501';
  end if;
  select coalesce(is_anonymous,true) into v_anonymous from auth.users where id=v_uid;
  if coalesce(v_anonymous,true) then
    raise exception 'Guest scores are not eligible for the leaderboard.' using errcode='42501';
  end if;
  if p_mode is null or p_mode not in ('practice','bot') then
    raise exception 'Invalid solo run mode.';
  end if;
  if (p_mode='bot' and (p_difficulty is null or p_difficulty not in ('easy','normal','hard','expert','impossible')))
     or (p_mode='practice' and p_difficulty is not null) then
    raise exception 'Invalid run difficulty.';
  end if;
  if not exists(
    select 1 from public.swipe_profiles p
    where p.id=v_uid
      and nullif(btrim(p.username),'') is not null
      and coalesce(p.is_deleted,false)=false
      and (not coalesce(p.is_banned,false) or (p.banned_until is not null and p.banned_until<=now()))
  ) then
    raise exception 'Your Swiper profile cannot submit scores.' using errcode='42501';
  end if;
  perform pg_advisory_xact_lock(hashtextextended(v_uid::text,0));
  update public.swiper_score_runs set status='abandoned'
  where user_id=v_uid and status='active';
  insert into public.swiper_score_runs(user_id,mode,difficulty)
  values(v_uid,p_mode,p_difficulty) returning id into v_run;
  return v_run;
end
$function$;

create or replace function public.swiper_pause_score_run(p_run_id uuid)
returns void
language plpgsql
security definer
set search_path=''
as $function$
begin
  if auth.uid() is null then
    raise exception 'Sign in required.' using errcode='42501';
  end if;
  update public.swiper_score_runs
  set paused_at=clock_timestamp()
  where id=p_run_id and user_id=auth.uid() and status='active' and paused_at is null;
end
$function$;

create or replace function public.swiper_resume_score_run(p_run_id uuid)
returns void
language plpgsql
security definer
set search_path=''
as $function$
begin
  if auth.uid() is null then
    raise exception 'Sign in required.' using errcode='42501';
  end if;
  update public.swiper_score_runs
  set paused_seconds=paused_seconds+greatest(0,floor(extract(epoch from(clock_timestamp()-paused_at)))::integer),
      paused_at=null
  where id=p_run_id and user_id=auth.uid() and status='active' and paused_at is not null;
end
$function$;

create or replace function public.swiper_record_score_run_move(p_run_id uuid,p_lane integer)
returns integer language plpgsql security definer set search_path=''
as $function$
declare v_uid uuid:=auth.uid(); v_run public.swiper_score_runs%rowtype;
begin
 if v_uid is null then raise exception 'Sign in required.' using errcode='42501'; end if;
 if p_lane not in (0,1) then raise exception 'Invalid lane.'; end if;
 if exists(select 1 from auth.users u where u.id=v_uid and coalesce(u.is_anonymous,true)) then raise exception 'Guest runs cannot submit leaderboard scores.' using errcode='42501'; end if;
 select * into v_run from public.swiper_score_runs where id=p_run_id and user_id=v_uid for update;
 if not found or v_run.status<>'active' then raise exception 'This score run is no longer active.'; end if;
 if v_run.paused_at is not null then raise exception 'Resume your run before moving.'; end if;
 if v_run.last_lane is not distinct from p_lane then return v_run.input_count; end if;
 if v_run.last_input_at is not null and clock_timestamp()-v_run.last_input_at<interval '120 milliseconds' then raise exception 'Please slow down your lane changes.'; end if;
 update public.swiper_score_runs set input_count=input_count+1,last_lane=p_lane,last_input_at=clock_timestamp() where id=p_run_id returning input_count into v_run.input_count;
 return v_run.input_count;
end
$function$;

drop function if exists public.swipe_submit_score(integer,text,text);
create or replace function public.swipe_submit_score(p_run_id uuid)
returns jsonb
language plpgsql
security definer
set search_path=''
as $function$
declare
  v_uid uuid:=auth.uid();
  v_run public.swiper_score_runs%rowtype;
  v_username text;
  v_score integer;
  v_score_id bigint;
  v_ranked jsonb;
  v_anonymous boolean;
  v_elapsed integer;
  v_required_inputs integer;
begin
  if v_uid is null then
    raise exception 'Sign in with a registered Swiper account to submit scores.' using errcode='42501';
  end if;
  select coalesce(is_anonymous,true) into v_anonymous from auth.users where id=v_uid;
  if coalesce(v_anonymous,true) then
    raise exception 'Guest scores are not eligible for the leaderboard.' using errcode='42501';
  end if;
  select * into v_run from public.swiper_score_runs
  where id=p_run_id and user_id=v_uid for update;
  if not found or v_run.status<>'active' then
    raise exception 'This run is invalid, expired, or already submitted.' using errcode='42501';
  end if;
  if v_run.paused_at is not null then
    raise exception 'Resume your run before submitting it.';
  end if;
  v_elapsed:=floor(extract(epoch from(clock_timestamp()-v_run.started_at)))::integer-v_run.paused_seconds-2;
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
  v_score:=greatest(0,v_elapsed);
  select p.username into v_username
  from public.swipe_profiles p
  where p.id=v_uid
    and coalesce(p.is_deleted,false)=false
    and (not coalesce(p.is_banned,false) or (p.banned_until is not null and p.banned_until<=now()))
  for update;
  if not found or nullif(btrim(v_username),'') is null then
    raise exception 'Your Swiper profile cannot submit scores.' using errcode='42501';
  end if;
  if exists(
    select 1 from public.swipe_scores s
    where s.user_id=v_uid and s.created_at>clock_timestamp()-interval '2 seconds'
  ) then
    raise exception 'Please wait a moment before submitting another score.';
  end if;
  update public.swiper_score_runs
  set status='completed',score=v_score,completed_at=clock_timestamp()
  where id=p_run_id;
  insert into public.swipe_scores(player_name,score,mode,difficulty,user_id)
  values(v_username,v_score,v_run.mode,v_run.difficulty,v_uid)
  returning id into v_score_id;
  v_ranked:=public.swipe_record_game(v_score);
  return coalesce(v_ranked,'{}'::jsonb)||jsonb_build_object('score_id',v_score_id,'score',v_score);
end
$function$;

revoke all on function public.swiper_start_score_run(text,text) from public,anon,authenticated;
revoke all on function public.swiper_pause_score_run(uuid) from public,anon,authenticated;
revoke all on function public.swiper_resume_score_run(uuid) from public,anon,authenticated;
revoke all on function public.swiper_record_score_run_move(uuid,integer) from public,anon,authenticated;
revoke all on function public.swipe_submit_score(uuid) from public,anon,authenticated;
revoke all on function public.swipe_record_game(integer) from public,anon,authenticated;
grant execute on function public.swiper_start_score_run(text,text) to authenticated;
grant execute on function public.swiper_pause_score_run(uuid) to authenticated;
grant execute on function public.swiper_resume_score_run(uuid) to authenticated;
grant execute on function public.swiper_record_score_run_move(uuid,integer) to authenticated;
grant execute on function public.swipe_submit_score(uuid) to authenticated;

-- 9) Remove stale direct room-player write policies. Multiplayer state changes
--    are handled by scoped RPCs; authenticated clients have no table write grants.
drop policy if exists "Players update own room record" on public.swipe_room_players;
drop policy if exists "Signed-in users join rooms" on public.swipe_room_players;

-- The service-role-only policy documents the trusted multiplayer writer.
drop policy if exists swipe_room_players_service_role_all on public.swipe_room_players;
create policy swipe_room_players_service_role_all
on public.swipe_room_players
for all
to service_role
using (true)
with check (true);

-- 10) Direct voice signaling is private and limited to active chat or match members.
drop policy if exists swiper_voice_broadcast_read on realtime.messages;
create policy swiper_voice_broadcast_read
on realtime.messages
for select
to authenticated
using (
  extension in ('broadcast','presence')
  and (
    (
      realtime.topic() ~ '^swiper-voice-[0-9a-fA-F-]{36}$'
      and public.swipe_is_conversation_member(
        substring(realtime.topic() from '^swiper-voice-([0-9a-fA-F-]{36})$')::uuid
      )
    )
    or (
      realtime.topic() ~ '^swiper-voice-match-[0-9a-fA-F-]{36}$'
      and exists (
        select 1 from public.swipe_room_players rp
        where rp.room_id=substring(realtime.topic() from '^swiper-voice-match-([0-9a-fA-F-]{36})$')::uuid
          and rp.user_id=(select auth.uid())
      )
    )
  )
  and coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false)=false
);

drop policy if exists swiper_voice_broadcast_send on realtime.messages;
create policy swiper_voice_broadcast_send
on realtime.messages
for insert
to authenticated
with check (
  extension in ('broadcast','presence')
  and (
    (
      realtime.topic() ~ '^swiper-voice-[0-9a-fA-F-]{36}$'
      and public.swipe_is_conversation_member(
        substring(realtime.topic() from '^swiper-voice-([0-9a-fA-F-]{36})$')::uuid
      )
    )
    or (
      realtime.topic() ~ '^swiper-voice-match-[0-9a-fA-F-]{36}$'
      and exists (
        select 1 from public.swipe_room_players rp
        where rp.room_id=substring(realtime.topic() from '^swiper-voice-match-([0-9a-fA-F-]{36})$')::uuid
          and rp.user_id=(select auth.uid())
      )
    )
  )
  and coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false)=false
);


-- Multiplayer competitive scoring hardening (2026-12-06)
-- Multiplayer score integrity: server-observed lane transitions and server-derived scores.
alter table public.swipe_room_players
  add column if not exists match_input_count integer not null default 0 check (match_input_count >= 0),
  add column if not exists last_match_input_at timestamptz;

create or replace function public.swipe_update_match_lane(p_room_id uuid,p_lane integer)
returns boolean language plpgsql security definer set search_path=''
as $function$
declare v_uid uuid:=auth.uid(); v_room public.swipe_rooms%rowtype; v_player public.swipe_room_players%rowtype; v_now timestamptz:=clock_timestamp();
begin
 if v_uid is null then raise exception 'Sign in to update your match.' using errcode='42501'; end if;
 if p_room_id is null or p_lane is null or p_lane not in (0,1) then raise exception 'Invalid match lane.' using errcode='22023'; end if;
 select * into v_room from public.swipe_rooms where id=p_room_id for update;
 if not found or v_room.status<>'playing' then raise exception 'Active match not found.' using errcode='42501'; end if;
 if v_room.score_started_at is null or v_now<v_room.score_started_at then raise exception 'The match countdown has not finished.' using errcode='55000'; end if;
 select * into v_player from public.swipe_room_players where room_id=p_room_id and user_id=v_uid for update;
 if not found or not v_player.alive then raise exception 'You are not an active player in this match.' using errcode='42501'; end if;
 if v_player.lane=p_lane then update public.swipe_room_players set last_seen_at=v_now where id=v_player.id; return true; end if;
 if v_player.last_match_input_at is not null and v_now-v_player.last_match_input_at<interval '120 milliseconds' then return false; end if;
 update public.swipe_room_players set lane=p_lane,match_input_count=match_input_count+1,last_match_input_at=v_now,last_seen_at=v_now where id=v_player.id;
 return true;
end;
$function$;

create or replace function public.swipe_submit_match_score(p_room_id uuid,p_score integer)
returns jsonb language plpgsql security definer set search_path='pg_catalog','public','auth','pg_temp'
as $function$
declare
 v_uid uuid:=auth.uid(); v_room public.swipe_rooms%rowtype; v_player public.swipe_room_players%rowtype;
 v_score integer; v_elapsed integer; v_required_inputs integer; v_winner smallint; v_team_one integer; v_team_two integer;
begin
 if v_uid is null then raise exception 'Sign in to submit your match result.' using errcode='42501'; end if;
 if p_room_id is null then raise exception 'Match ID is required.' using errcode='22023'; end if;
 select * into v_room from public.swipe_rooms where id=p_room_id for update;
 if not found then raise exception 'Match not found.'; end if;
 select * into v_player from public.swipe_room_players where room_id=p_room_id and user_id=v_uid for update;
 if not found then raise exception 'You are not a player in this match.' using errcode='42501'; end if;
 if v_room.status='finished' then return public.swipe_match_status(p_room_id); end if;
 if v_room.status<>'playing' then raise exception 'This match is not currently playing.'; end if;
 if not v_player.alive then return public.swipe_match_status(p_room_id); end if;
 if v_room.score_started_at is null or clock_timestamp()<v_room.score_started_at then raise exception 'The server match clock has not started.' using errcode='55000'; end if;
 v_elapsed:=floor(extract(epoch from(clock_timestamp()-v_room.score_started_at)))::integer;
 if v_elapsed<1 then raise exception 'Finish at least one second of gameplay.'; end if;
 if v_elapsed>21600 then raise exception 'This match exceeded the maximum allowed duration.'; end if;
 v_required_inputs:=greatest(1,ceil(v_elapsed::numeric/20)::integer);
 if v_player.match_input_count<v_required_inputs then raise exception 'This match is missing required gameplay activity. Competitive score was not recorded.'; end if;
 -- The legacy client p_score argument is intentionally ignored.
 v_score:=v_elapsed;
 update public.swipe_room_players set score=v_score,alive=false,last_seen_at=clock_timestamp() where id=v_player.id and alive=true;
 if not found then return public.swipe_match_status(p_room_id); end if;
 if not exists(select 1 from public.swipe_room_players where room_id=p_room_id and alive=true) then
  select coalesce(sum(score) filter(where team_number=1),0),coalesce(sum(score) filter(where team_number=2),0) into v_team_one,v_team_two from public.swipe_room_players where room_id=p_room_id;
  v_winner:=case when v_team_one>v_team_two then 1 when v_team_two>v_team_one then 2 else null end;
  update public.swipe_rooms set status='finished',finished_at=coalesce(finished_at,clock_timestamp()),forfeit_team=null,winner_team=v_winner,finish_reason='eliminated' where id=p_room_id and status='playing';
  insert into public.swipe_match_results(room_id,user_id,player_name,team_number,score,outcome,finish_reason)
  select p_room_id,rp.user_id,rp.player_name,rp.team_number,rp.score,case when v_winner is null then 'draw' when rp.team_number=v_winner then 'win' else 'loss' end,'eliminated'
  from public.swipe_room_players rp where rp.room_id=p_room_id and rp.user_id is not null on conflict(room_id,user_id) do nothing;
  insert into public.swipe_scores(player_name,score,mode,difficulty,user_id,room_id)
  select coalesce(p.username,rp.player_name),rp.score,'quick',null,rp.user_id,p_room_id
  from public.swipe_room_players rp join auth.users au on au.id=rp.user_id and coalesce(au.is_anonymous,false)=false
  left join public.swipe_profiles p on p.id=rp.user_id where rp.room_id=p_room_id
  on conflict(room_id,user_id) where room_id is not null do nothing;
 end if;
 return public.swipe_match_status(p_room_id);
end;
$function$;

revoke all on function public.swipe_use_match_attack(uuid,text) from public,anon,authenticated;
grant execute on function public.swipe_use_match_attack(uuid,text) to service_role;

create index if not exists idx_radio_queue_track_id on public.radio_queue(track_id);
create index if not exists idx_radio_skip_votes_track_id on public.radio_skip_votes(track_id);
create index if not exists idx_radio_station_current_track_id on public.radio_station(current_track_id);
create index if not exists idx_redeem_submissions_target_user_id on public.redeem_submissions(target_user_id);
create index if not exists idx_swiper_chat_moderation_reviewed_by on public.swiper_chat_moderation(reviewed_by);
create index if not exists idx_swiper_chat_moderation_events_user_id on public.swiper_chat_moderation_events(user_id);
create index if not exists idx_swiper_forum_feedback_user_id on public.swiper_forum_feedback(user_id);
create index if not exists idx_swiper_forum_likes_user_id on public.swiper_forum_likes(user_id);
create index if not exists idx_swiper_forum_posts_fixed_by on public.swiper_forum_posts(fixed_by);
create index if not exists idx_swiper_forum_posts_user_id on public.swiper_forum_posts(user_id);
create index if not exists idx_swiper_forum_replies_user_id on public.swiper_forum_replies(user_id);
create index if not exists idx_swiper_global_chat_messages_user_id on public.swiper_global_chat_messages(user_id);
create index if not exists idx_swiper_shop_inventory_item_id on public.swiper_shop_inventory(item_id);
create index if not exists idx_swiper_shop_transactions_user_id on public.swiper_shop_transactions(user_id);
create index if not exists idx_swiper_update_logs_created_by on public.swiper_update_logs(created_by);

-- Online match competitive status hardening (2026-12-06)
-- Multiplayer match results remain visible in the match UI, but are not
-- competitive leaderboard records until collision simulation is server-authoritative.
alter table public.swipe_match_results
  add column if not exists competitive_verified boolean not null default false;

create or replace function public.swipe_match_status(p_room_id uuid)
returns jsonb
language plpgsql
security definer
set search_path='pg_catalog','public','auth','pg_temp'
as $function$
declare
 v_uid uuid:=auth.uid();
 v_room public.swipe_rooms%rowtype;
 v_player_number integer;
 v_team integer;
 v_players jsonb;
begin
 if v_uid is null then raise exception 'Sign in to check your match.'; end if;
 select * into v_room from public.swipe_rooms where id=p_room_id;
 if not found or not exists(select 1 from public.swipe_room_players where room_id=p_room_id and user_id=v_uid) then
  raise exception 'Match not found for this account.';
 end if;
 select player_number,team_number into v_player_number,v_team
 from public.swipe_room_players where room_id=p_room_id and user_id=v_uid;
 select coalesce(jsonb_agg(jsonb_build_object(
  'player_number',rp.player_number,'team_number',rp.team_number,'player_name',rp.player_name,
  'score',case when rp.alive and v_room.status='playing'
    then greatest(rp.score,floor(extract(epoch from(now()-coalesce(v_room.score_started_at,v_room.started_at+interval '7 seconds'))))::integer)
    else rp.score end,
  'alive',rp.alive,'lane',rp.lane,'perk',rp.perk,'shield_charges',rp.shield_charges,
  'smoke_until',rp.smoke_until,'speed_until',rp.speed_until,'ceiling_spike_until',rp.ceiling_spike_until,
  'avatar_color',coalesce(p.avatar_color,'#70eee2'),'avatar_shape',coalesce(p.avatar_shape,'square'),
  'equipped_orbs',coalesce((select jsonb_agg(jsonb_build_object('id',o.id,'name',o.name,'rarity',o.rarity,'image_url',o.image_url,'slot',eo.slot,'rarity_color',r.color,'rarity_effect',r.effect) order by eo.slot)
    from public.swiper_equipped_orbs eo join public.swiper_orbs o on o.id=eo.orb_id join public.swiper_orb_rarities r on r.name=o.rarity
    where eo.user_id=rp.user_id and o.active),'[]'::jsonb)
 ) order by rp.player_number),'[]'::jsonb) into v_players
 from public.swipe_room_players rp left join public.swipe_profiles p on p.id=rp.user_id
 where rp.room_id=p_room_id;
 return jsonb_build_object(
  'room_id',v_room.id,'status',v_room.status,'player_number',v_player_number,'team_number',v_team,
  'team_size',v_room.team_size,'max_players',v_room.max_players,'players',v_players,
  'started_at',v_room.started_at,'finished_at',v_room.finished_at,'forfeit_team',v_room.forfeit_team,
  'winner_team',v_room.winner_team,'finish_reason',v_room.finish_reason,
  'competitive',false,
  'competitive_reason','Online match results are saved for match display only until server-side collision verification is complete.'
 );
end;
$function$;

create or replace function public.swipe_submit_match_score(p_room_id uuid,p_score integer)
returns jsonb
language plpgsql
security definer
set search_path='pg_catalog','public','auth','pg_temp'
as $function$
declare
 v_uid uuid:=auth.uid();
 v_room public.swipe_rooms%rowtype;
 v_player public.swipe_room_players%rowtype;
 v_score integer;
 v_elapsed integer;
 v_required_inputs integer;
 v_winner smallint;
 v_team_one integer;
 v_team_two integer;
begin
 if v_uid is null then raise exception 'Sign in to submit your match result.' using errcode='42501'; end if;
 if p_room_id is null then raise exception 'Match ID is required.' using errcode='22023'; end if;
 select * into v_room from public.swipe_rooms where id=p_room_id for update;
 if not found then raise exception 'Match not found.'; end if;
 select * into v_player from public.swipe_room_players where room_id=p_room_id and user_id=v_uid for update;
 if not found then raise exception 'You are not a player in this match.' using errcode='42501'; end if;
 if v_room.status='finished' then return public.swipe_match_status(p_room_id); end if;
 if v_room.status<>'playing' then raise exception 'This match is not currently playing.'; end if;
 if not v_player.alive then return public.swipe_match_status(p_room_id); end if;
 if v_room.score_started_at is null or clock_timestamp()<v_room.score_started_at then raise exception 'The server match clock has not started.' using errcode='55000'; end if;
 v_elapsed:=floor(extract(epoch from(clock_timestamp()-v_room.score_started_at)))::integer;
 if v_elapsed<1 then raise exception 'Finish at least one second of gameplay.'; end if;
 if v_elapsed>21600 then raise exception 'This match exceeded the maximum allowed duration.'; end if;
 v_required_inputs:=greatest(1,ceil(v_elapsed::numeric/20)::integer);
 if v_player.match_input_count<v_required_inputs then
  raise exception 'This match is missing required gameplay activity. The result was not recorded.';
 end if;
 -- Client p_score is deliberately ignored. Match result remains noncompetitive.
 v_score:=v_elapsed;
 update public.swipe_room_players set score=v_score,alive=false,last_seen_at=clock_timestamp()
 where id=v_player.id and alive=true;
 if not found then return public.swipe_match_status(p_room_id); end if;
 if not exists(select 1 from public.swipe_room_players where room_id=p_room_id and alive=true) then
  select coalesce(sum(score) filter(where team_number=1),0),
         coalesce(sum(score) filter(where team_number=2),0)
  into v_team_one,v_team_two from public.swipe_room_players where room_id=p_room_id;
  v_winner:=case when v_team_one>v_team_two then 1 when v_team_two>v_team_one then 2 else null end;
  update public.swipe_rooms
  set status='finished',finished_at=coalesce(finished_at,clock_timestamp()),
      forfeit_team=null,winner_team=v_winner,finish_reason='eliminated'
  where id=p_room_id and status='playing';
  insert into public.swipe_match_results(room_id,user_id,player_name,team_number,score,outcome,finish_reason,competitive_verified)
  select p_room_id,rp.user_id,rp.player_name,rp.team_number,rp.score,
    case when v_winner is null then 'draw' when rp.team_number=v_winner then 'win' else 'loss' end,
    'eliminated',false
  from public.swipe_room_players rp
  where rp.room_id=p_room_id and rp.user_id is not null
  on conflict(room_id,user_id) do nothing;
  -- Intentionally do not write to swipe_scores or award ranked match progression.
 end if;
 return public.swipe_match_status(p_room_id);
end;
$function$;

create or replace function public.swipe_record_completed_match(p_room_id uuid)
returns jsonb
language plpgsql
security definer
set search_path='pg_catalog','public','auth','pg_temp'
as $function$
declare
 v_uid uuid:=auth.uid();
 v_result public.swipe_match_results%rowtype;
 v_profile public.swipe_profiles%rowtype;
begin
 if v_uid is null or coalesce((auth.jwt()->>'is_anonymous')::boolean,false) then
  raise exception 'Sign in to record competitive match stats.';
 end if;
 select * into v_result from public.swipe_match_results
 where room_id=p_room_id and user_id=v_uid and finish_reason='eliminated'
 for update;
 if not found then return jsonb_build_object('recorded',false,'reason','no_completed_match'); end if;
 if not coalesce(v_result.competitive_verified,false) then
  return jsonb_build_object('recorded',false,'competitive',false,'reason','online_scoring_not_competitive');
 end if;
 if v_result.stats_recorded_at is not null then
  select * into v_profile from public.swipe_profiles where id=v_uid;
  return jsonb_build_object('recorded',false,'games_played',v_profile.games_played,'rank_name',v_profile.rank_name);
 end if;
 update public.swipe_match_results set stats_recorded_at=now()
 where room_id=p_room_id and user_id=v_uid and competitive_verified=true;
 return jsonb_build_object('recorded',true,'competitive',true);
end;
$function$;

-- RLS init-plan optimization (2026-12-06)
do $migration$
declare
 r record;
 v_using text;
 v_check text;
begin
 for r in
  select * from pg_policies
  where schemaname='public'
    and policyname in (
      'Moderators can resolve chat suspensions',
      'Players can read own chat moderation status',
      'Players and moderators can read moderation events',
      'Players can create forum posts',
      'Forum posts are public to signed in players',
      'Only moderators can update forum status',
      'Players can reply to forum posts',
      'Forum replies are readable by signed in players',
      'Players can submit private feedback',
      'Submitters and moderators can read feedback',
      'Players can like forum posts',
      'Forum likes are readable by signed in players',
      'Players can remove their forum likes',
      'Players can delete their own global chat messages'
    )
 loop
  if r.qual is not null then
   v_using:=replace(replace(r.qual,'auth.uid()','(select auth.uid())'),'auth.jwt()','(select auth.jwt())');
   execute format('alter policy %I on public.%I using (%s)',r.policyname,r.tablename,v_using);
  end if;
  if r.with_check is not null then
   v_check:=replace(replace(r.with_check,'auth.uid()','(select auth.uid())'),'auth.jwt()','(select auth.jwt())');
   execute format('alter policy %I on public.%I with check (%s)',r.policyname,r.tablename,v_check);
  end if;
 end loop;
end
$migration$;
-- Server-owned solo run sessions: clients can no longer choose leaderboard scores.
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
create index if not exists swiper_score_runs_user_status_idx on public.swiper_score_runs(user_id,status,started_at desc);
alter table public.swiper_score_runs enable row level security;
revoke all on public.swiper_score_runs from public,anon,authenticated;

create or replace function public.swiper_start_score_run(p_mode text,p_difficulty text default null)
returns uuid language plpgsql security definer set search_path=''
as $fn$
declare v_uid uuid:=auth.uid(); v_run uuid; v_anonymous boolean;
begin
 if v_uid is null then raise exception 'Sign in with a registered account to submit scores.' using errcode='42501'; end if;
 select coalesce(is_anonymous,true) into v_anonymous from auth.users where id=v_uid;
 if coalesce(v_anonymous,true) then raise exception 'Guest scores are not eligible for the leaderboard.' using errcode='42501'; end if;
 if p_mode is null or p_mode not in ('practice','bot') then raise exception 'Invalid solo run mode.'; end if;
 if (p_mode='bot' and (p_difficulty is null or p_difficulty not in ('easy','normal','hard','expert','impossible')))
    or (p_mode='practice' and p_difficulty is not null) then raise exception 'Invalid run difficulty.'; end if;
 if not exists(select 1 from public.swipe_profiles p where p.id=v_uid and nullif(btrim(p.username),'') is not null and coalesce(p.is_deleted,false)=false and (not coalesce(p.is_banned,false) or (p.banned_until is not null and p.banned_until<=now()))) then
   raise exception 'Your Swiper profile cannot submit scores.' using errcode='42501';
 end if;
 perform pg_advisory_xact_lock(hashtextextended(v_uid::text,0));
 update public.swiper_score_runs set status='abandoned' where user_id=v_uid and status='active';
 insert into public.swiper_score_runs(user_id,mode,difficulty) values(v_uid,p_mode,p_difficulty) returning id into v_run;
 return v_run;
end
$fn$;

create or replace function public.swiper_pause_score_run(p_run_id uuid)
returns void language plpgsql security definer set search_path=''
as $fn$
begin
 if auth.uid() is null then raise exception 'Sign in required.' using errcode='42501'; end if;
 update public.swiper_score_runs set paused_at=clock_timestamp()
 where id=p_run_id and user_id=auth.uid() and status='active' and paused_at is null;
end
$fn$;

create or replace function public.swiper_resume_score_run(p_run_id uuid)
returns void language plpgsql security definer set search_path=''
as $fn$
begin
 if auth.uid() is null then raise exception 'Sign in required.' using errcode='42501'; end if;
 update public.swiper_score_runs
 set paused_seconds=paused_seconds+greatest(0,floor(extract(epoch from(clock_timestamp()-paused_at)))::integer),
     paused_at=null
 where id=p_run_id and user_id=auth.uid() and status='active' and paused_at is not null;
end
$fn$;

drop function if exists public.swipe_submit_score(integer,text,text);
create or replace function public.swipe_submit_score(p_run_id uuid)
returns jsonb language plpgsql security definer set search_path=''
as $fn$
declare
 v_uid uuid:=auth.uid(); v_run public.swiper_score_runs%rowtype;
 v_username text; v_score integer; v_score_id bigint; v_ranked jsonb; v_anonymous boolean;
 v_elapsed integer;
begin
 if v_uid is null then raise exception 'Sign in with a registered Swiper account to submit scores.' using errcode='42501'; end if;
 select coalesce(is_anonymous,true) into v_anonymous from auth.users where id=v_uid;
 if coalesce(v_anonymous,true) then raise exception 'Guest scores are not eligible for the leaderboard.' using errcode='42501'; end if;
 select * into v_run from public.swiper_score_runs where id=p_run_id and user_id=v_uid for update;
 if not found or v_run.status<>'active' then raise exception 'This run is invalid, expired, or already submitted.' using errcode='42501'; end if;
 if v_run.paused_at is not null then raise exception 'Resume your run before submitting it.'; end if;
 v_elapsed:=floor(extract(epoch from(clock_timestamp()-v_run.started_at)))::integer-v_run.paused_seconds-2;
 if v_elapsed<1 then raise exception 'Finish at least one second of gameplay before submitting.'; end if;
 if v_elapsed>21600 then raise exception 'This run exceeded the maximum allowed duration.'; end if;
 select p.username into v_username from public.swipe_profiles p
 where p.id=v_uid and coalesce(p.is_deleted,false)=false
   and (not coalesce(p.is_banned,false) or (p.banned_until is not null and p.banned_until<=now()))
 for update;
 if not found or nullif(btrim(v_username),'') is null then raise exception 'Your Swiper profile cannot submit scores.' using errcode='42501'; end if;
 if exists(select 1 from public.swipe_scores s where s.user_id=v_uid and s.created_at>clock_timestamp()-interval '2 seconds') then
   raise exception 'Please wait a moment before submitting another score.';
 end if;
 update public.swiper_score_runs set status='completed',score=v_score,completed_at=clock_timestamp() where id=p_run_id;
 insert into public.swipe_scores(player_name,score,mode,difficulty,user_id)
 values(v_username,v_score,v_run.mode,v_run.difficulty,v_uid) returning id into v_score_id;
 v_ranked:=public.swipe_record_game(v_score);
 return coalesce(v_ranked,'{}'::jsonb)||jsonb_build_object('score_id',v_score_id,'score',v_score);
end
$fn$;

revoke all on function public.swiper_start_score_run(text,text) from public,anon,authenticated;
revoke all on function public.swiper_pause_score_run(uuid) from public,anon,authenticated;
revoke all on function public.swiper_resume_score_run(uuid) from public,anon,authenticated;
revoke all on function public.swipe_submit_score(uuid) from public,anon,authenticated;
grant execute on function public.swiper_start_score_run(text,text) to authenticated;
grant execute on function public.swiper_pause_score_run(uuid) to authenticated;
grant execute on function public.swiper_resume_score_run(uuid) to authenticated;
grant execute on function public.swipe_submit_score(uuid) to authenticated;

-- Direct-call WebRTC signaling is private and scoped to conversation members
-- or players in the corresponding live match.
drop policy if exists swiper_voice_broadcast_read on realtime.messages;
drop policy if exists swiper_voice_broadcast_send on realtime.messages;
create policy swiper_voice_broadcast_read on realtime.messages for select to authenticated
using (
 extension in ('broadcast','presence') and (
  (realtime.topic() ~ '^swiper-voice-[0-9a-fA-F-]{36}$'
   and public.swipe_is_conversation_member(substring(realtime.topic() from '^swiper-voice-([0-9a-fA-F-]{36})$')::uuid))
  or
  (realtime.topic() ~ '^swiper-voice-match-[0-9a-fA-F-]{36}$'
   and exists(select 1 from public.swipe_room_players rp where rp.room_id=substring(realtime.topic() from '^swiper-voice-match-([0-9a-fA-F-]{36})$')::uuid and rp.user_id=(select auth.uid())))
 ) and coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false)=false
);
create policy swiper_voice_broadcast_send on realtime.messages for insert to authenticated
with check (
 extension in ('broadcast','presence') and (
  (realtime.topic() ~ '^swiper-voice-[0-9a-fA-F-]{36}$'
   and public.swipe_is_conversation_member(substring(realtime.topic() from '^swiper-voice-([0-9a-fA-F-]{36})$')::uuid))
  or
  (realtime.topic() ~ '^swiper-voice-match-[0-9a-fA-F-]{36}$'
   and exists(select 1 from public.swipe_room_players rp where rp.room_id=substring(realtime.topic() from '^swiper-voice-match-([0-9a-fA-F-]{36})$')::uuid and rp.user_id=(select auth.uid())))
 ) and coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false)=false
);

-- Service-role-only station switching can seed an empty station, never replace
-- an existing selection. The Edge Function pre-check is backed by this guard.
create or replace function public.radio_switch_to_audius(p_track_id uuid)
returns boolean language plpgsql security definer set search_path=''
as $fn$
declare v_provider text;
begin
 select provider into v_provider from public.radio_tracks where id=p_track_id and is_active=true;
 if v_provider is distinct from 'audius' then raise exception 'Only active Audius tracks can be played'; end if;
 update public.radio_station set current_track_id=p_track_id,started_at=now(),is_playing=true,updated_at=now()
 where id=1 and current_track_id is null;
 return found;
end
$fn$;
revoke all on function public.radio_switch_to_audius(uuid) from public,anon,authenticated;
grant execute on function public.radio_switch_to_audius(uuid) to service_role;

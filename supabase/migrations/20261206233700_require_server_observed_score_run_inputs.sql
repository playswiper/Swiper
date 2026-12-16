alter table public.swiper_score_runs
 add column if not exists input_count integer not null default 0 check (input_count>=0),
 add column if not exists last_lane smallint,
 add column if not exists last_input_at timestamptz;

create or replace function public.swiper_record_score_run_move(p_run_id uuid,p_lane integer)
returns integer language plpgsql security definer set search_path=''
as $fn$
declare v_uid uuid:=auth.uid(); v_run public.swiper_score_runs%rowtype;
begin
 if v_uid is null then raise exception 'Sign in required.' using errcode='42501'; end if;
 if p_lane not in (0,1) then raise exception 'Invalid lane.'; end if;
 if exists(select 1 from auth.users u where u.id=v_uid and coalesce(u.is_anonymous,true)) then
   raise exception 'Guest runs cannot submit leaderboard scores.' using errcode='42501';
 end if;
 select * into v_run from public.swiper_score_runs where id=p_run_id and user_id=v_uid for update;
 if not found or v_run.status<>'active' then raise exception 'This score run is no longer active.'; end if;
 if v_run.paused_at is not null then raise exception 'Resume your run before moving.'; end if;
 if v_run.last_lane is not distinct from p_lane then return v_run.input_count; end if;
 if v_run.last_input_at is not null and clock_timestamp()-v_run.last_input_at<interval '120 milliseconds' then
   raise exception 'Please slow down your lane changes.';
 end if;
 update public.swiper_score_runs
 set input_count=input_count+1,last_lane=p_lane,last_input_at=clock_timestamp()
 where id=p_run_id returning input_count into v_run.input_count;
 return v_run.input_count;
end
$fn$;

create or replace function public.swipe_submit_score(p_run_id uuid)
returns jsonb language plpgsql security definer set search_path=''
as $fn$
declare
 v_uid uuid:=auth.uid(); v_run public.swiper_score_runs%rowtype;
 v_username text; v_score integer; v_score_id bigint; v_ranked jsonb; v_anonymous boolean;
 v_elapsed integer; v_required_inputs integer;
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
 v_required_inputs:=greatest(1,ceil(v_elapsed::numeric/20)::integer);
 if v_run.input_count<v_required_inputs then raise exception 'This run is missing required lane-change activity.'; end if;
 v_score:=greatest(0,v_elapsed);
 select p.username into v_username from public.swipe_profiles p
 where p.id=v_uid and coalesce(p.is_deleted,false)=false
   and (not coalesce(p.is_banned,false) or (p.banned_until is not null and p.banned_until<=now()))
 for update;
 if not found or nullif(btrim(v_username),'') is null then raise exception 'Your Swiper profile cannot submit scores.' using errcode='42501'; end if;
 if exists(select 1 from public.swipe_scores s where s.user_id=v_uid and s.created_at>clock_timestamp()-interval '2 seconds') then raise exception 'Please wait a moment before submitting another score.'; end if;
 update public.swiper_score_runs set status='completed',score=v_score,completed_at=clock_timestamp() where id=p_run_id;
 insert into public.swipe_scores(player_name,score,mode,difficulty,user_id)
 values(v_username,v_score,v_run.mode,v_run.difficulty,v_uid) returning id into v_score_id;
 v_ranked:=public.swipe_record_game(v_score);
 return coalesce(v_ranked,'{}'::jsonb)||jsonb_build_object('score_id',v_score_id,'score',v_score);
end
$fn$;
revoke all on function public.swiper_record_score_run_move(uuid,integer) from public,anon,authenticated;
grant execute on function public.swiper_record_score_run_move(uuid,integer) to authenticated;
revoke all on function public.swipe_submit_score(uuid) from public,anon,authenticated;
grant execute on function public.swipe_submit_score(uuid) to authenticated;
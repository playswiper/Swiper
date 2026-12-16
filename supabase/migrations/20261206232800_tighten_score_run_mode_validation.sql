alter table public.swiper_score_runs drop constraint if exists swiper_score_runs_mode_difficulty_check;
alter table public.swiper_score_runs add constraint swiper_score_runs_mode_difficulty_check check (
 (mode='bot' and difficulty is not null and difficulty in ('easy','normal','hard','expert','impossible'))
 or (mode='practice' and difficulty is null)
);
create or replace function public.swiper_start_score_run(p_mode text,p_difficulty text default null)
returns uuid language plpgsql security definer set search_path=''
as $fn$
declare v_uid uuid:=auth.uid(); v_run uuid; v_anonymous boolean;
begin
 if v_uid is null then raise exception 'Sign in with a registered account to submit scores.' using errcode='42501'; end if;
 select coalesce(is_anonymous,true) into v_anonymous from auth.users where id=v_uid;
 if coalesce(v_anonymous,true) then raise exception 'Guest scores are not eligible for the leaderboard.' using errcode='42501'; end if;
 if p_mode is null or p_mode not in ('practice','bot') then raise exception 'Invalid solo run mode.'; end if;
 if (p_mode='bot' and (p_difficulty is null or p_difficulty not in ('easy','normal','hard','expert','impossible'))) or (p_mode='practice' and p_difficulty is not null) then raise exception 'Invalid run difficulty.'; end if;
 if not exists(select 1 from public.swipe_profiles p where p.id=v_uid and nullif(btrim(p.username),'') is not null and coalesce(p.is_deleted,false)=false and (not coalesce(p.is_banned,false) or (p.banned_until is not null and p.banned_until<=now()))) then raise exception 'Your Swiper profile cannot submit scores.' using errcode='42501'; end if;
 perform pg_advisory_xact_lock(hashtextextended(v_uid::text,0));
 update public.swiper_score_runs set status='abandoned' where user_id=v_uid and status='active';
 insert into public.swiper_score_runs(user_id,mode,difficulty) values(v_uid,p_mode,p_difficulty) returning id into v_run;
 return v_run;
end
$fn$;
revoke all on function public.swiper_start_score_run(text,text) from public,anon,authenticated;
grant execute on function public.swiper_start_score_run(text,text) to authenticated;
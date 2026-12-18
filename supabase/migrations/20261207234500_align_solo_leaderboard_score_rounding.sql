create or replace function public.swipe_submit_score(p_run_id uuid)
returns jsonb language plpgsql security definer set search_path to ''
as $function$
declare
 v_uid uuid:=auth.uid(); v_run public.swiper_score_runs%rowtype; v_username text;
 v_score integer; v_score_id bigint; v_ranked jsonb; v_anonymous boolean;
 v_elapsed integer; v_required_inputs integer;
begin
 if v_uid is null then raise exception 'Sign in with a registered Swiper account to submit scores.' using errcode='42501'; end if;
 select coalesce(is_anonymous,true) into v_anonymous from auth.users where id=v_uid;
 if coalesce(v_anonymous,true) then raise exception 'Guest scores are not eligible for the leaderboard.' using errcode='42501'; end if;
 select * into v_run from public.swiper_score_runs where id=p_run_id and user_id=v_uid for update;
 if not found or v_run.status<>'active' then raise exception 'This run is invalid, expired, or already submitted.' using errcode='42501'; end if;
 if v_run.paused_at is not null then raise exception 'Resume your run before submitting it.'; end if;
 v_elapsed:=ceil(extract(epoch from(clock_timestamp()-v_run.started_at))-v_run.paused_seconds-2)::integer;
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
 update public.swiper_score_runs set status='completed',score=v_score,completed_at=clock_timestamp() where id=p_run_id;
 if not v_run.leaderboard_enabled then return jsonb_build_object('leaderboard_enabled',false,'score',v_score,'recorded',true); end if;
 if exists(select 1 from public.swipe_scores s where s.user_id=v_uid and s.created_at>clock_timestamp()-interval '2 seconds') then
  raise exception 'Please wait a moment before submitting another score.';
 end if;
 insert into public.swipe_scores(player_name,score,mode,difficulty,user_id,replay_run_id)
 values(v_username,v_score,v_run.mode,v_run.difficulty,v_uid,p_run_id) returning id into v_score_id;
 v_ranked:=public.swipe_record_game(v_score);
 return coalesce(v_ranked,'{}'::jsonb)||jsonb_build_object('leaderboard_enabled',true,'score_id',v_score_id,'score',v_score);
end
$function$;
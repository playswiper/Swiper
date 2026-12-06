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
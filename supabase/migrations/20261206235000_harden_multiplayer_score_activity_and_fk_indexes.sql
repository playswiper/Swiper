-- Multiplayer score integrity: the server records each lane transition and
-- derives the final score from the server-owned match clock.
alter table public.swipe_room_players
  add column if not exists match_input_count integer not null default 0
    check (match_input_count >= 0),
  add column if not exists last_match_input_at timestamptz;

create or replace function public.swipe_update_match_lane(p_room_id uuid,p_lane integer)
returns boolean language plpgsql security definer set search_path=''
as $function$
declare
  v_uid uuid:=auth.uid();
  v_room public.swipe_rooms%rowtype;
  v_player public.swipe_room_players%rowtype;
  v_now timestamptz:=clock_timestamp();
begin
  if v_uid is null then raise exception 'Sign in to update your match.' using errcode='42501'; end if;
  if p_room_id is null or p_lane is null or p_lane not in (0,1) then raise exception 'Invalid match lane.' using errcode='22023'; end if;
  select * into v_room from public.swipe_rooms where id=p_room_id for update;
  if not found or v_room.status<>'playing' then raise exception 'Active match not found.' using errcode='42501'; end if;
  if v_room.score_started_at is null or v_now<v_room.score_started_at then raise exception 'The match countdown has not finished.' using errcode='55000'; end if;
  select * into v_player from public.swipe_room_players where room_id=p_room_id and user_id=v_uid for update;
  if not found or not v_player.alive then raise exception 'You are not an active player in this match.' using errcode='42501'; end if;
  if v_player.lane=p_lane then
    update public.swipe_room_players set last_seen_at=v_now where id=v_player.id;
    return true;
  end if;
  if v_player.last_match_input_at is not null and v_now-v_player.last_match_input_at<interval '120 milliseconds' then return false; end if;
  update public.swipe_room_players set lane=p_lane,match_input_count=match_input_count+1,last_match_input_at=v_now,last_seen_at=v_now where id=v_player.id;
  return true;
end;
$function$;

create or replace function public.swipe_submit_match_score(p_room_id uuid,p_score integer)
returns jsonb language plpgsql security definer set search_path='pg_catalog','public','auth','pg_temp'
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
  if v_player.match_input_count<v_required_inputs then raise exception 'This match is missing required gameplay activity. Competitive score was not recorded.'; end if;
  -- p_score is retained for RPC compatibility but is deliberately ignored.
  v_score:=v_elapsed;
  update public.swipe_room_players set score=v_score,alive=false,last_seen_at=clock_timestamp() where id=v_player.id and alive=true;
  if not found then return public.swipe_match_status(p_room_id); end if;
  if not exists(select 1 from public.swipe_room_players where room_id=p_room_id and alive=true) then
    select coalesce(sum(score) filter(where team_number=1),0),coalesce(sum(score) filter(where team_number=2),0)
    into v_team_one,v_team_two from public.swipe_room_players where room_id=p_room_id;
    v_winner:=case when v_team_one>v_team_two then 1 when v_team_two>v_team_one then 2 else null end;
    update public.swipe_rooms set status='finished',finished_at=coalesce(finished_at,clock_timestamp()),forfeit_team=null,winner_team=v_winner,finish_reason='eliminated' where id=p_room_id and status='playing';
    insert into public.swipe_match_results(room_id,user_id,player_name,team_number,score,outcome,finish_reason)
    select p_room_id,rp.user_id,rp.player_name,rp.team_number,rp.score,case when v_winner is null then 'draw' when rp.team_number=v_winner then 'win' else 'loss' end,'eliminated'
    from public.swipe_room_players rp where rp.room_id=p_room_id and rp.user_id is not null
    on conflict(room_id,user_id) do nothing;
    insert into public.swipe_scores(player_name,score,mode,difficulty,user_id,room_id)
    select coalesce(p.username,rp.player_name),rp.score,'quick',null,rp.user_id,p_room_id
    from public.swipe_room_players rp
    join auth.users au on au.id=rp.user_id and coalesce(au.is_anonymous,false)=false
    left join public.swipe_profiles p on p.id=rp.user_id
    where rp.room_id=p_room_id
    on conflict(room_id,user_id) where room_id is not null do nothing;
  end if;
  return public.swipe_match_status(p_room_id);
end;
$function$;

-- Legacy attack endpoint had no browser caller and granted unlimited team attacks.
revoke all on function public.swipe_use_match_attack(uuid,text) from public,anon,authenticated;
grant execute on function public.swipe_use_match_attack(uuid,text) to service_role;

-- Cover the 15 foreign keys reported by the performance advisor.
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
-- Multiplayer entry fees, eligibility and exact server-side winner resolution.
alter table public.swipe_room_players
  add column if not exists competitive_entry boolean not null default false,
  add column if not exists competitive_entry_confirmed boolean not null default false;

update public.swipe_room_players
set competitive_entry=false,competitive_entry_confirmed=true
where competitive_entry_confirmed=false;

create schema if not exists private;

CREATE OR REPLACE FUNCTION private.swiper_charge_match_entry(p_user_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_uid uuid:=auth.uid(); v_anonymous boolean; v_balance bigint;
begin
 if v_uid is null or p_user_id is distinct from v_uid then raise exception 'You can only pay for your own match entry.' using errcode='42501'; end if;
 select coalesce(u.is_anonymous,true) into v_anonymous from auth.users u where u.id=v_uid;
 if coalesce(v_anonymous,true) then raise exception 'Sign in with a registered account to enter competitive matches.' using errcode='42501'; end if;
 if not exists(select 1 from public.swipe_profiles p where p.id=v_uid and nullif(btrim(p.username),'') is not null and coalesce(p.is_deleted,false)=false and (not coalesce(p.is_banned,false) or (p.banned_until is not null and p.banned_until<=now()))) then raise exception 'Your Swiper profile cannot enter competitive matches.' using errcode='42501'; end if;
 insert into public.swiper_shop_wallets(user_id,points) values(v_uid,0) on conflict(user_id) do nothing;
 select points into v_balance from public.swiper_shop_wallets where user_id=v_uid for update;
 if coalesce(v_balance,0)<350 then raise exception 'You need 350 coins to enter this competitive match. Your balance is %.',coalesce(v_balance,0); end if;
 update public.swiper_shop_wallets set points=points-350,updated_at=clock_timestamp() where user_id=v_uid;
 insert into public.swiper_shop_transactions(user_id,transaction_type,points_delta,description) values(v_uid,'match_entry',-350,'Competitive multiplayer entry fee — 350 coins');
end $function$
;

CREATE OR REPLACE FUNCTION public.swipe_lobby_create(p_team_size integer, p_mode text DEFAULT 'teams'::text, p_competitive boolean DEFAULT false)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'auth', 'pg_temp'
 SET statement_timeout TO '5s'
AS $function$
declare
  v_uid uuid:=auth.uid();
  v_name text;
  v_room uuid;
  v_team integer;
  v_mode text:=lower(coalesce(p_mode,'teams'));
  v_guest boolean:=coalesce(auth.jwt()->>'is_anonymous','false')='true';
  v_competitive boolean:=coalesce(p_competitive,false);
begin
  if v_uid is null or coalesce(auth.jwt()->>'is_anonymous','false')='true' then raise exception 'A registered account is required to use Online Lobbies.' using errcode='42501'; end if;
  if p_team_size is null or p_team_size<1 or p_team_size>5 then
    raise exception 'Choose a valid lobby size.';
  end if;
  if v_mode not in ('1v1','teams') then
    raise exception 'Choose 1v1 or Teams. Tournament lobbies are no longer available.';
  end if;
  if (v_mode='1v1' and p_team_size<>1) or (v_mode='teams' and p_team_size<2) then
    raise exception 'The selected lobby mode does not match its team size.';
  end if;

  select left(btrim(case when v_guest then 'Guest'
    else coalesce(nullif(p.display_name,''),p.username) end),20)
  into v_name
  from public.swipe_profiles p where p.id=v_uid;
  if coalesce(v_name,'')='' then v_name:='Player'; end if;

  perform pg_advisory_xact_lock(hashtext('swiper_match_user'),hashtext(v_uid::text));

  if exists(
    select 1 from public.swipe_room_players rp
    join public.swipe_rooms r on r.id=rp.room_id
    where rp.user_id=v_uid and r.status='waiting'
      and r.created_at>=now()-interval '30 minutes'
      and not r.tournament_mode
  ) then
    raise exception 'You already have an open lobby. Rejoin it or leave it before creating another.';
  end if;
  if exists(
    select 1 from public.swipe_room_players rp
    join public.swipe_rooms r on r.id=rp.room_id
    where rp.user_id=v_uid and r.status='playing'
  ) then
    raise exception 'You are already in a match. Finish or leave it before creating another lobby.';
  end if;

  delete from public.swipe_rooms r
  where r.status='waiting' and r.created_at<now()-interval '30 minutes';

  if v_competitive then perform private.swiper_charge_match_entry(v_uid); end if;
  insert into public.swipe_rooms(status,max_players,team_size,tournament_mode)
  values('waiting',p_team_size*2,p_team_size,false)
  returning id into v_room;

  v_team:=case when random()<0.5 then 1 else 2 end;
  insert into public.swipe_room_players
    (room_id,player_token,player_name,player_number,score,alive,user_id,team_number,last_seen_at,competitive_entry,competitive_entry_confirmed)
  values(v_room,replace(gen_random_uuid()::text||gen_random_uuid()::text,'-',''),
    v_name,1,0,true,v_uid,v_team,now(),v_competitive,true);

  return jsonb_build_object(
    'room_id',v_room,'status','waiting','player_number',1,
    'team_number',v_team,'team_size',p_team_size,
    'max_players',p_team_size*2,'tournament_mode',false,'competitive_entry',v_competitive
  );
end;
$function$
;

CREATE OR REPLACE FUNCTION public.swipe_lobby_join(p_room_id uuid, p_competitive boolean DEFAULT false)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'auth', 'pg_temp'
 SET statement_timeout TO '5s'
AS $function$
declare
  v_uid uuid:=auth.uid();
  v_name text;
  v_room public.swipe_rooms%rowtype;
  v_count integer;
  v_player integer;
  v_team integer;
  v_red integer;
  v_blue integer;
  v_guest boolean:=coalesce(auth.jwt()->>'is_anonymous','false')='true';
  v_competitive boolean:=coalesce(p_competitive,false);
begin
  if v_uid is null or coalesce(auth.jwt()->>'is_anonymous','false')='true' then raise exception 'A registered account is required to use Online Lobbies.' using errcode='42501'; end if;
  select left(btrim(case when v_guest then 'Guest'
    else coalesce(nullif(p.display_name,''),p.username) end),20)
  into v_name from public.swipe_profiles p where p.id=v_uid;
  if coalesce(v_name,'')='' then v_name:='Player'; end if;

  perform pg_advisory_xact_lock(hashtext('swiper_match_user'),hashtext(v_uid::text));
  perform pg_advisory_xact_lock(hashtext(p_room_id::text));

  select * into v_room from public.swipe_rooms where id=p_room_id for update;
  if not found or v_room.status<>'waiting' then
    raise exception 'This lobby has already started or is no longer available.';
  end if;
  if v_room.tournament_mode then
    raise exception 'Tournament lobbies are no longer available. Choose a regular lobby.';
  end if;
  if v_room.created_at<now()-interval '30 minutes' then
    delete from public.swipe_rooms where id=p_room_id and status='waiting';
    raise exception 'This lobby expired. Refresh and choose another one.';
  end if;

  delete from public.swipe_room_players rp
  using public.swipe_rooms r
  where rp.room_id=r.id and rp.user_id=v_uid
    and r.status='waiting' and rp.last_seen_at<now()-interval '15 seconds';
  delete from public.swipe_rooms r
  where r.status='waiting'
    and not exists(select 1 from public.swipe_room_players rp where rp.room_id=r.id);

  if exists(
    select 1 from public.swipe_room_players rp
    join public.swipe_rooms r on r.id=rp.room_id
    where rp.user_id=v_uid and rp.room_id<>p_room_id
      and r.status in ('waiting','playing')
  ) then
    raise exception 'You are already in another lobby or match. Leave it before joining this one.';
  end if;

  delete from public.swipe_room_players
  where room_id=p_room_id and last_seen_at<now()-interval '2 minutes';

  if exists(select 1 from public.swipe_room_players where room_id=p_room_id and user_id=v_uid) then
    update public.swipe_room_players set last_seen_at=now()
    where room_id=p_room_id and user_id=v_uid;
    select player_number,team_number,competitive_entry into v_player,v_team,v_competitive
    from public.swipe_room_players where room_id=p_room_id and user_id=v_uid;
    return jsonb_build_object(
      'room_id',p_room_id,'status',v_room.status,'player_number',v_player,
      'team_number',v_team,'team_size',v_room.team_size,
      'max_players',v_room.max_players,'tournament_mode',false,'competitive_entry',coalesce(v_competitive,false)
    );
  end if;

  select count(*)::integer,
    count(*) filter(where team_number=1)::integer,
    count(*) filter(where team_number=2)::integer
  into v_count,v_red,v_blue
  from public.swipe_room_players where room_id=p_room_id;

  if v_count>=v_room.max_players then
    raise exception 'Max players reached. This lobby has already started.';
  end if;

  select slots.seat into v_player
  from generate_series(1,v_room.max_players) as slots(seat)
  where not exists(
    select 1 from public.swipe_room_players rp
    where rp.room_id=p_room_id and rp.player_number=slots.seat
  )
  order by slots.seat limit 1;
  if v_player is null then raise exception 'Max players reached. This lobby has already started.'; end if;

  if v_red<v_blue then v_team:=1;
  elsif v_blue<v_red then v_team:=2;
  else v_team:=case when random()<0.5 then 1 else 2 end;
  end if;

  if v_competitive then perform private.swiper_charge_match_entry(v_uid); end if;
  insert into public.swipe_room_players
    (room_id,player_token,player_name,player_number,score,alive,user_id,team_number,last_seen_at,competitive_entry,competitive_entry_confirmed)
  values(p_room_id,replace(gen_random_uuid()::text||gen_random_uuid()::text,'-',''),
    v_name,v_player,0,true,v_uid,v_team,now(),v_competitive,true);

  v_count:=v_count+1;
  if v_count>=v_room.max_players then
    update public.swipe_rooms set status='playing',started_at=coalesce(started_at,now())
    where id=p_room_id and status='waiting';
  end if;

  return jsonb_build_object(
    'room_id',p_room_id,
    'status',case when v_count>=v_room.max_players then 'playing' else 'waiting' end,
    'player_number',v_player,'team_number',v_team,
    'team_size',v_room.team_size,'max_players',v_room.max_players,
    'tournament_mode',false,'competitive_entry',v_competitive
  );
end;
$function$
;

CREATE OR REPLACE FUNCTION public.swipe_find_team_match(p_team_size integer, p_perk text, p_competitive boolean DEFAULT false)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'auth', 'pg_temp'
 SET statement_timeout TO '5s'
AS $function$
declare
  v_uid uuid:=auth.uid();
  v_result jsonb;
  v_room uuid;
  v_previous_active_room uuid;
  v_saved_perk text;
  v_competitive boolean:=coalesce(p_competitive,false);
  v_saved_competitive boolean;
  v_entry_confirmed boolean;
begin
  if v_uid is null then raise exception 'Sign in before matchmaking.'; end if;
  if p_perk is null or p_perk not in ('shield','speed','smoke') then
    raise exception 'Choose a valid perk.';
  end if;

  select r.id into v_previous_active_room
  from public.swipe_room_players rp
  join public.swipe_rooms r on r.id=rp.room_id
  where rp.user_id=v_uid and r.status='playing'
  order by rp.joined_at desc
  limit 1;

  v_result:=public.swipe_find_match(p_team_size);
  v_room:=(v_result->>'room_id')::uuid;

  if v_previous_active_room is not null and v_previous_active_room=v_room then
    -- Rejoining the same active match must not refill a shield or change a perk mid-run.
    select perk,competitive_entry into v_saved_perk,v_saved_competitive
    from public.swipe_room_players where room_id=v_room and user_id=v_uid;
    if not found then raise exception 'Your player seat was not found in this match.'; end if;
    return v_result||jsonb_build_object('perk',v_saved_perk,'competitive_entry',coalesce(v_saved_competitive,false));
  end if;

  select competitive_entry,competitive_entry_confirmed into v_saved_competitive,v_entry_confirmed
  from public.swipe_room_players where room_id=v_room and user_id=v_uid for update;
  if not found then raise exception 'Your matchmaking seat could not be found.'; end if;
  if coalesce(v_entry_confirmed,false) then
    v_competitive:=coalesce(v_saved_competitive,false);
  elsif v_competitive then
    perform private.swiper_charge_match_entry(v_uid);
  end if;
  update public.swipe_room_players
     set perk=p_perk,shield_charges=case when p_perk='shield' then 1 else 0 end,
         competitive_entry=v_competitive,competitive_entry_confirmed=true
   where room_id=v_room and user_id=v_uid;
  if not found then raise exception 'Your matchmaking seat could not be updated.'; end if;
  return v_result||jsonb_build_object('perk',p_perk,'competitive_entry',v_competitive);
end;
$function$
;

CREATE OR REPLACE FUNCTION public.swiper_process_match_collisions(p_room_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'auth'
AS $function$
declare
  v_room public.swipe_rooms%rowtype;
  v_player public.swipe_room_players%rowtype;
  v_obstacle record;
  v_elapsed integer;
  v_lane integer;
  v_last integer;
  v_team_one integer;
  v_team_two integer;
  v_team_end_ms integer;
  v_team_one_end_ms integer;
  v_team_two_end_ms integer;
  v_winner smallint;
begin
  select * into v_room from public.swipe_rooms where id=p_room_id for update;
  if not found or v_room.status<>'playing' or v_room.score_started_at is null then return; end if;
  v_elapsed:=greatest(0,floor(extract(epoch from(clock_timestamp()-v_room.score_started_at))*1000)::integer);
  if v_elapsed<=0 then return; end if;
  v_elapsed:=least(v_elapsed,21600000);

  for v_player in
    select * from public.swipe_room_players
    where room_id=p_room_id and alive=true and user_id is not null
    order by player_number for update
  loop
    v_last:=v_player.last_resolved_obstacle_index;
    insert into public.swiper_match_replay_events
      (room_id,user_id,elapsed_ms,event_type,lane,x_pct,floating,obstacle_index)
    select p_room_id,v_player.user_id,o.spawn_ms,'spike',o.lane,103.2,false,o.obstacle_index
    from public.swiper_match_obstacles(p_room_id,v_elapsed) o
    where o.spawn_ms<=v_elapsed
    on conflict do nothing;

    for v_obstacle in
      select * from public.swiper_match_obstacles(p_room_id,v_elapsed)
      where collision_ms<=v_elapsed and obstacle_index>v_last
      order by obstacle_index
    loop
      select e.lane into v_lane
      from public.swiper_match_replay_events e
      where e.room_id=p_room_id and e.user_id=v_player.user_id
        and e.event_type='lane' and e.elapsed_ms<=v_obstacle.collision_ms
      order by e.elapsed_ms desc,e.id desc limit 1;
      v_lane:=coalesce(v_lane,0);
      if v_lane=v_obstacle.lane then
        insert into public.swiper_match_replay_events
          (room_id,user_id,elapsed_ms,event_type,lane,x_pct,floating,obstacle_index)
        values(p_room_id,v_player.user_id,v_obstacle.collision_ms,'collision',
               v_lane,16.6,false,v_obstacle.obstacle_index)
        on conflict do nothing;
        update public.swipe_room_players
        set alive=false,score=ceil(v_obstacle.collision_ms/1000.0)::integer,
            last_resolved_obstacle_index=v_obstacle.obstacle_index,
            last_seen_at=clock_timestamp()
        where id=v_player.id;
        v_last:=v_obstacle.obstacle_index;
        exit;
      end if;
      v_last:=v_obstacle.obstacle_index;
    end loop;
    update public.swipe_room_players
      set last_resolved_obstacle_index=greatest(last_resolved_obstacle_index,v_last)
    where id=v_player.id;
  end loop;

  if not exists(select 1 from public.swipe_room_players where room_id=p_room_id and team_number=1 and alive=true)
     or not exists(select 1 from public.swipe_room_players where room_id=p_room_id and team_number=2 and alive=true) then
    select max(e.elapsed_ms) filter(where rp.team_number=1),
           max(e.elapsed_ms) filter(where rp.team_number=2)
      into v_team_one_end_ms,v_team_two_end_ms
    from public.swiper_match_replay_events e
    join public.swipe_room_players rp on rp.room_id=e.room_id and rp.user_id=e.user_id
    where e.room_id=p_room_id and e.event_type='collision';
    v_team_one_end_ms:=coalesce(v_team_one_end_ms,v_elapsed);
    v_team_two_end_ms:=coalesce(v_team_two_end_ms,v_elapsed);
    v_team_end_ms:=case
      when not exists(select 1 from public.swipe_room_players where room_id=p_room_id and team_number=1 and alive=true)
        then v_team_one_end_ms else v_team_two_end_ms end;
    update public.swipe_room_players
      set alive=false,score=greatest(score,ceil(v_team_end_ms/1000.0)::integer),last_seen_at=clock_timestamp()
    where room_id=p_room_id and alive=true;
    -- Use exact server collision milliseconds; displayed scores remain whole seconds.
    v_winner:=case when v_team_one_end_ms>v_team_two_end_ms then 1
                   when v_team_two_end_ms>v_team_one_end_ms then 2 else null end;
    update public.swipe_rooms
      set status='finished',finished_at=coalesce(finished_at,clock_timestamp()),
          winner_team=v_winner,forfeit_team=null,finish_reason='eliminated'
    where id=p_room_id and status='playing';
    insert into public.swipe_match_results
      (room_id,user_id,player_name,team_number,score,outcome,finish_reason,competitive_verified)
    select p_room_id,rp.user_id,rp.player_name,rp.team_number,rp.score,
      case when v_winner is null then 'draw'
           when rp.team_number=v_winner then 'win' else 'loss' end,
      'eliminated',coalesce(rp.competitive_entry,false)
    from public.swipe_room_players rp
    where rp.room_id=p_room_id and rp.user_id is not null
    on conflict(room_id,user_id) do update
      set score=excluded.score,outcome=excluded.outcome,
          finish_reason=excluded.finish_reason,competitive_verified=excluded.competitive_verified;
  end if;
end
$function$
;

CREATE OR REPLACE FUNCTION public.swipe_match_status(p_room_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'auth', 'pg_temp'
AS $function$
declare
 v_uid uuid:=auth.uid();
 v_room public.swipe_rooms%rowtype;
 v_player_number integer;
 v_team integer;
 v_players jsonb;
 v_competitive boolean:=false;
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
 select coalesce(rp.competitive_entry,false) into v_competitive
 from public.swipe_room_players rp where rp.room_id=p_room_id and rp.user_id=v_uid;
 return jsonb_build_object(
  'room_id',v_room.id,'status',v_room.status,'player_number',v_player_number,'team_number',v_team,
  'team_size',v_room.team_size,'max_players',v_room.max_players,'players',v_players,
  'started_at',v_room.started_at,'score_started_at',v_room.score_started_at,
  'finished_at',v_room.finished_at,'forfeit_team',v_room.forfeit_team,
  'winner_team',v_room.winner_team,'finish_reason',v_room.finish_reason,
  'competitive',coalesce(v_competitive,false),
  'competitive_entry',coalesce(v_competitive,false),
  'competitive_reason',case when v_competitive then 'Your 350-coin entry is eligible for server-verified match results.'
    else 'This match is not eligible for competitive results.' end
 );
end
$function$
;

revoke all on function public.swipe_find_team_match(integer,text) from public,anon,authenticated;
revoke all on function public.swipe_lobby_create(integer,text) from public,anon,authenticated;
revoke all on function public.swipe_lobby_join(uuid) from public,anon,authenticated;
revoke all on function public.swipe_find_team_match(integer,text,boolean) from public,anon,authenticated;
revoke all on function public.swipe_lobby_create(integer,text,boolean) from public,anon,authenticated;
revoke all on function public.swipe_lobby_join(uuid,boolean) from public,anon,authenticated;
grant execute on function public.swipe_find_team_match(integer,text,boolean) to authenticated;
grant execute on function public.swipe_lobby_create(integer,text,boolean) to authenticated;
grant execute on function public.swipe_lobby_join(uuid,boolean) to authenticated;
revoke all on function public.swiper_get_match_replay(uuid) from public,anon,authenticated;

-- Swiper host-managed custom Online Lobbies.
alter table public.swipe_rooms add column if not exists lobby_name text not null default 'Swiper Lobby', add column if not exists host_user_id uuid, add column if not exists lobby_locked boolean not null default false, add column if not exists lobby_locked_at timestamptz, add column if not exists team_config jsonb not null default '{"team1":1,"team2":1}'::jsonb;
update public.swipe_rooms r set host_user_id=(select rp.user_id from public.swipe_room_players rp where rp.room_id=r.id order by rp.player_number limit 1) where host_user_id is null;

create or replace function public.swipe_lobby_create_custom(p_name text,p_team_config jsonb,p_competitive boolean default false) returns jsonb language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' set statement_timeout to '5s' as $$
declare v_uid uuid:=auth.uid();v_cfg jsonb:=coalesce(p_team_config,'{"team1":1,"team2":1}'::jsonb);v1 int;v2 int;vtotal int;vsize int;v_mode text;v_data jsonb;v_room uuid;
begin
 if v_uid is null or coalesce(auth.jwt()->>'is_anonymous','false')='true' then raise exception 'Registered account required.' using errcode='42501';end if;
 v1:=coalesce((v_cfg->>'team1')::int,0);v2:=coalesce((v_cfg->>'team2')::int,0);
 if jsonb_typeof(v_cfg)<>'object' or v1<1 or v2<1 or v1>5 or v2>5 or v1+v2>10 then raise exception 'Each team must have 1-5 seats (10 players total maximum).';end if;
 vtotal:=v1+v2;vsize:=greatest(v1,v2);v_mode:=case when vtotal=2 and vsize=1 then '1v1' else 'teams' end;
 v_data:=public.swipe_lobby_create(vsize,v_mode,coalesce(p_competitive,false));v_room:=(v_data->>'room_id')::uuid;
 update public.swipe_rooms set lobby_name=left(btrim(coalesce(nullif(p_name,''),'Swiper Lobby')),40),host_user_id=v_uid,team_config=v_cfg,max_players=vtotal,team_size=vsize where id=v_room;
 update public.swipe_room_players set team_number=1 where room_id=v_room and user_id=v_uid;
 return v_data||jsonb_build_object('lobby_name',left(btrim(coalesce(nullif(p_name,''),'Swiper Lobby')),40),'team_config',v_cfg,'host_user_id',v_uid);
end;$$;

create or replace function public.swipe_lobby_assign_team(p_room_id uuid,p_player_user_id uuid,p_team int) returns boolean language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $$
declare v_uid uuid:=auth.uid();v_room public.swipe_rooms%rowtype;v_count int;v_cap int;
begin
 select * into v_room from public.swipe_rooms where id=p_room_id for update;
 if not found or v_room.status<>'waiting' or v_room.host_user_id<>v_uid then raise exception 'Only the host can assign teams.' using errcode='42501';end if;
 if p_team not in (1,2) then raise exception 'Invalid team.';end if;
 v_cap:=coalesce((v_room.team_config->>('team'||p_team))::int,0);
 select count(*) into v_count from public.swipe_room_players where room_id=p_room_id and team_number=p_team and user_id<>p_player_user_id;
 if v_count>=v_cap then raise exception 'That team is full.';end if;
 update public.swipe_room_players set team_number=p_team,last_seen_at=now() where room_id=p_room_id and user_id=p_player_user_id;
 if not found then raise exception 'Player not found in lobby.';end if;return true;
end;$$;

create or replace function public.swipe_lobby_set_locked(p_room_id uuid,p_locked boolean) returns jsonb language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $$
declare v_room public.swipe_rooms%rowtype;
begin
 update public.swipe_rooms set lobby_locked=coalesce(p_locked,false),lobby_locked_at=case when coalesce(p_locked,false) then clock_timestamp() else null end where id=p_room_id and status='waiting' and host_user_id=auth.uid() returning * into v_room;
 if not found then raise exception 'Only the host can lock or unlock this lobby.' using errcode='42501';end if;
 return jsonb_build_object('locked',v_room.lobby_locked,'lobby_name',v_room.lobby_name);
end;$$;

create or replace function public.swipe_lobby_start(p_room_id uuid) returns jsonb language plpgsql security definer set search_path to 'pg_catalog','public','auth','pg_temp' as $$
declare v_room public.swipe_rooms%rowtype;v_count int;v1 int;v2 int;
begin
 select * into v_room from public.swipe_rooms where id=p_room_id for update;
 if not found or v_room.status<>'waiting' or v_room.host_user_id<>auth.uid() then raise exception 'Only the host can start this lobby.' using errcode='42501';end if;
 select count(*),count(*) filter(where team_number=1),count(*) filter(where team_number=2) into v_count,v1,v2 from public.swipe_room_players where room_id=p_room_id;
 if v_count<2 or v1<1 or v2<1 then raise exception 'At least two players, with one on each team, are required.';end if;
 update public.swipe_rooms set status='playing',started_at=clock_timestamp(),score_started_at=null,lobby_locked=true,lobby_locked_at=clock_timestamp() where id=p_room_id;
 return jsonb_build_object('room_id',p_room_id,'status','playing');
end;$$;

do $patch$ declare v_def text;begin
 select pg_get_functiondef('public.swipe_lobby_join(uuid,boolean)'::regprocedure) into v_def;
 if position('lobby_locked' in v_def)=0 then
 v_def:=replace(v_def,'if v_room.tournament_mode then','if coalesce(v_room.lobby_locked,false) then raise exception ''This lobby is LOCKED. Ask the host to unlock it.'';end if;'||chr(10)||' if v_room.tournament_mode then');
 v_def:=replace(v_def,'  if v_count>=v_room.max_players then'||chr(10)||'    update public.swipe_rooms set status=''playing'',started_at=coalesce(started_at,now())'||chr(10)||'    where id=p_room_id and status=''waiting'';'||chr(10)||'  end if;','  -- Host controls match start; full rooms stay in waiting status.');
 execute v_def;end if;
 select pg_get_functiondef('public.swipe_lobby_list()'::regprocedure) into v_def;
 if position('lobby_locked_at' in v_def)=0 then
 v_def:=replace(v_def,'''room_id'',r.id,''team_size'',r.team_size,''max_players'',r.max_players,','''room_id'',r.id,''team_size'',r.team_size,''max_players'',r.max_players,''lobby_name'',r.lobby_name,''locked'',r.lobby_locked,''team_config'',r.team_config,''host_user_id'',r.host_user_id,');
 v_def:=replace(v_def,'and r.max_players between 2 and 10','and r.max_players between 2 and 10 and (not coalesce(r.lobby_locked,false) or r.lobby_locked_at>clock_timestamp()-interval ''3 seconds'')');execute v_def;end if;
 select pg_get_functiondef('public.swipe_match_status(uuid)'::regprocedure) into v_def;
 v_def:=replace(v_def,'''player_number'',rp.player_number,''team_number'',rp.team_number,''player_name'',rp.player_name,','''player_number'',rp.player_number,''user_id'',rp.user_id,''team_number'',rp.team_number,''player_name'',rp.player_name,');
 v_def:=replace(v_def,'''room_id'',v_room.id,''status'',v_room.status,''player_number'',v_player_number,''team_number'',v_team,','''room_id'',v_room.id,''status'',v_room.status,''player_number'',v_player_number,''team_number'',v_team,''host_user_id'',v_room.host_user_id,''lobby_name'',v_room.lobby_name,''lobby_locked'',v_room.lobby_locked,''team_config'',v_room.team_config,');
 execute v_def;
end;$patch$;
revoke all on function public.swipe_lobby_create_custom(text,jsonb,boolean) from public,anon,authenticated;
revoke all on function public.swipe_lobby_assign_team(uuid,uuid,int) from public,anon,authenticated;
revoke all on function public.swipe_lobby_set_locked(uuid,boolean) from public,anon,authenticated;
revoke all on function public.swipe_lobby_start(uuid) from public,anon,authenticated;
grant execute on function public.swipe_lobby_create_custom(text,jsonb,boolean) to authenticated;
grant execute on function public.swipe_lobby_assign_team(uuid,uuid,int) to authenticated;
grant execute on function public.swipe_lobby_set_locked(uuid,boolean) to authenticated;
grant execute on function public.swipe_lobby_start(uuid) to authenticated;
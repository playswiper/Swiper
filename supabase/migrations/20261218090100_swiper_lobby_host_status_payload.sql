-- Match status returns lobby ownership, lock/name metadata, and stable player IDs for host UI.
do $patch$ declare v_def text;begin
 select pg_get_functiondef('public.swipe_match_status(uuid)'::regprocedure) into v_def;
 v_def:=replace(v_def,'''player_number'',rp.player_number,''team_number'',rp.team_number,''player_name'',rp.player_name,','''player_number'',rp.player_number,''user_id'',rp.user_id,''team_number'',rp.team_number,''player_name'',rp.player_name,');
 v_def:=replace(v_def,'''room_id'',v_room.id,''status'',v_room.status,''player_number'',v_player_number,''team_number'',v_team,','''room_id'',v_room.id,''status'',v_room.status,''player_number'',v_player_number,''team_number'',v_team,''host_user_id'',v_room.host_user_id,''lobby_name'',v_room.lobby_name,''lobby_locked'',v_room.lobby_locked,''team_config'',v_room.team_config,');
 execute v_def;end;$patch$;
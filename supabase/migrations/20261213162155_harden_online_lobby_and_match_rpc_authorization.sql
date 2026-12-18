-- Harden SECURITY DEFINER RPCs that bypass the direct-table RLS restrictions.
-- Anonymous Auth users can still have the Postgres role "authenticated", so these
-- checks must live inside the privileged RPC bodies.

do $security_patch$
declare
  v_oid oid;
  v_name text;
  v_definition text;
  v_original text;
  v_replacement text;
begin
  for v_name, v_oid in
    select p.proname, p.oid
    from pg_proc p
    join pg_namespace n on n.oid=p.pronamespace
    where n.nspname='public'
      and p.proname in ('swipe_lobby_create','swipe_lobby_join','swipe_lobby_list','swipe_update_match_lane')
  loop
    v_definition := pg_get_functiondef(v_oid);

    if v_name in ('swipe_lobby_create','swipe_lobby_join') then
      v_original := 'if v_uid is null then raise exception ''Please sign in first.''; end if;';
      v_replacement := 'if v_uid is null or coalesce(auth.jwt()->>''is_anonymous'',''false'')=''true'' then raise exception ''A registered account is required to use Online Lobbies.'' using errcode=''42501''; end if;';
    elsif v_name='swipe_lobby_list' then
      v_original := 'if v_uid is null then raise exception ''Sign in or use Guest Quick Play first.''; end if;';
      v_replacement := 'if v_uid is null or coalesce(auth.jwt()->>''is_anonymous'',''false'')=''true'' then raise exception ''A registered account is required to browse Online Lobbies.'' using errcode=''42501''; end if;';
    else
      v_original := 'perform public.swiper_process_match_collisions(p_room_id);';
      v_replacement := 'if not exists (select 1 from public.swipe_room_players where room_id=p_room_id and user_id=v_uid) then raise exception ''You are not a player in this match.'' using errcode=''42501''; end if;' || chr(10) || ' perform public.swiper_process_match_collisions(p_room_id);';
    end if;

    if position(v_original in v_definition)=0 then
      raise exception 'Expected source fragment not found in %; migration aborted.',v_name;
    end if;
    v_definition := replace(v_definition,v_original,v_replacement);
    execute v_definition;
  end loop;
end
$security_patch$;

do $verify$
begin
  if pg_get_functiondef('public.swipe_lobby_create(integer,text)'::regprocedure) not like '%is_anonymous%' then
    raise exception 'swipe_lobby_create anonymous guard missing';
  end if;
  if pg_get_functiondef('public.swipe_lobby_join(uuid)'::regprocedure) not like '%is_anonymous%' then
    raise exception 'swipe_lobby_join anonymous guard missing';
  end if;
  if pg_get_functiondef('public.swipe_lobby_list()'::regprocedure) not like '%is_anonymous%' then
    raise exception 'swipe_lobby_list anonymous guard missing';
  end if;
  if position('You are not a player in this match.' in pg_get_functiondef('public.swipe_update_match_lane(uuid,integer)'::regprocedure))=0 then
    raise exception 'swipe_update_match_lane membership guard missing';
  end if;
end
$verify$;

-- Private trigger functions execute through their attached triggers only.
-- Browser roles do not need direct EXECUTE privileges on these routines.
revoke execute on function private.enforce_swiper_forum_safety() from public, anon, authenticated;
revoke execute on function private.enforce_swiper_global_chat() from public, anon, authenticated;
revoke execute on function private.initialize_swiper_shop_wallet() from public, anon, authenticated;
revoke execute on function private.swiper_detect_community_issue() from public, anon, authenticated;
revoke execute on function private.swiper_prepare_community_issue_report() from public, anon, authenticated;
revoke execute on function private.sync_swipe_public_directory() from public, anon, authenticated;

do $$
declare v_bad integer;
begin
  select count(*) into v_bad
  from pg_proc p join pg_namespace n on n.oid=p.pronamespace
  where n.nspname='private'
    and p.proname in ('enforce_swiper_forum_safety','enforce_swiper_global_chat',
      'initialize_swiper_shop_wallet','swiper_detect_community_issue',
      'swiper_prepare_community_issue_report','sync_swipe_public_directory')
    and (has_function_privilege('anon',p.oid,'EXECUTE')
      or has_function_privilege('authenticated',p.oid,'EXECUTE'));
  if v_bad <> 0 then raise exception 'Private trigger functions still have browser EXECUTE privileges'; end if;
  if not has_function_privilege('authenticated','private.is_swiper_admin()','EXECUTE') then
    raise exception 'Authenticated admin policy helper lost required EXECUTE privilege';
  end if;
  if not has_function_privilege('authenticated','private.swiper_status_outage_report_status_internal()','EXECUTE')
     or not has_function_privilege('anon','private.swiper_status_outage_report_status_internal()','EXECUTE') then
    raise exception 'Public status wrapper lost required helper EXECUTE privilege';
  end if;
end
$$;

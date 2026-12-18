create or replace function public.swipe_ack_login_message()
returns boolean
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'auth', 'pg_temp'
as $function$
declare
  v_uid uuid := auth.uid();
  v_changed integer;
begin
  if v_uid is null
     or coalesce((auth.jwt()->>'is_anonymous')::boolean, false) then
    raise exception 'Sign in with a registered account to acknowledge this message.'
      using errcode = '42501';
  end if;

  update public.swipe_profiles
     set login_message_setting = 1
   where id = v_uid
     and login_message_setting = 2;

  get diagnostics v_changed = row_count;
  if v_changed = 1 then return true; end if;

  if exists (
    select 1 from public.swipe_profiles
     where id = v_uid and login_message_setting = 1
  ) then
    return true;
  end if;

  raise exception 'Could not reset your login message flag.';
end;
$function$;

create or replace function public.swipe_cleanup_challenges()
returns integer
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'auth', 'pg_temp'
as $function$
declare
  v_uid uuid := auth.uid();
  v_count integer;
begin
  if v_uid is null
     or coalesce((auth.jwt()->>'is_anonymous')::boolean, false) then
    raise exception 'Sign in with a registered account to manage challenges.'
      using errcode = '42501';
  end if;

  delete from public.swipe_challenges c
   where (c.challenger_id = v_uid or c.challenged_id = v_uid)
     and (
       c.status = 'declined'
       or (
         c.room_id is not null
         and exists (
           select 1 from public.swipe_rooms r
            where r.id = c.room_id and r.status = 'finished'
         )
       )
     );

  get diagnostics v_count = row_count;
  return v_count;
end;
$function$;

do $verify$
begin
  if position('is_anonymous' in pg_get_functiondef('public.swipe_ack_login_message()'::regprocedure)) = 0
     or position('is_anonymous' in pg_get_functiondef('public.swipe_cleanup_challenges()'::regprocedure)) = 0 then
    raise exception 'Anonymous-account guard verification failed.';
  end if;
end;
$verify$;

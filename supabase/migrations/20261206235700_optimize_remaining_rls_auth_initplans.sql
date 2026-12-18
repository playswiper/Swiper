do $migration$
declare
 r record;
 v_using text;
 v_check text;
begin
 for r in
  select * from pg_policies
  where schemaname='public'
    and policyname in (
      'Moderators can resolve chat suspensions',
      'Players can read own chat moderation status',
      'Players and moderators can read moderation events',
      'Players can create forum posts',
      'Forum posts are public to signed in players',
      'Only moderators can update forum status',
      'Players can reply to forum posts',
      'Forum replies are readable by signed in players',
      'Players can submit private feedback',
      'Submitters and moderators can read feedback',
      'Players can like forum posts',
      'Forum likes are readable by signed in players',
      'Players can remove their forum likes',
      'Players can delete their own global chat messages'
    )
 loop
  if r.qual is not null then
   v_using:=replace(replace(r.qual,'auth.uid()','(select auth.uid())'),'auth.jwt()','(select auth.jwt())');
   execute format('alter policy %I on public.%I using (%s)',r.policyname,r.tablename,v_using);
  end if;
  if r.with_check is not null then
   v_check:=replace(replace(r.with_check,'auth.uid()','(select auth.uid())'),'auth.jwt()','(select auth.jwt())');
   execute format('alter policy %I on public.%I with check (%s)',r.policyname,r.tablename,v_check);
  end if;
 end loop;
end
$migration$;
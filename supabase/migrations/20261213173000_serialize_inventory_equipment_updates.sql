
create or replace function public.swiper_orb_equip(p_orb_id uuid, p_slot smallint default null)
returns jsonb language plpgsql security definer set search_path = ''
as $function$
declare v_uid uuid:=auth.uid(); v_slot smallint; v_count integer; v_reserved integer;
begin
 if v_uid is null or coalesce((auth.jwt()->>'is_anonymous')::boolean,false) then raise exception 'Sign in to equip orbs.'; end if;
 perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_uid::text,0));
 select reserved_quantity into v_reserved from public.swiper_orb_inventory
 where user_id=v_uid and orb_id=p_orb_id and quantity>0 for update;
 if not found then raise exception 'You do not own this orb.'; end if;
 if v_reserved>0 then raise exception 'This orb is reserved in a trade. Remove it from the offer before equipping.'; end if;
 if exists(select 1 from public.swiper_equipped_orbs where user_id=v_uid and orb_id=p_orb_id)
 then return jsonb_build_object('equipped',true,'already_equipped',true); end if;
 select count(*) into v_count from public.swiper_equipped_orbs where user_id=v_uid;
 if p_slot is null then
  if v_count>=6 then raise exception 'You can equip up to 6 orbs.'; end if;
  select g.slot into v_slot from generate_series(1,6) g(slot)
  where not exists(select 1 from public.swiper_equipped_orbs e where e.user_id=v_uid and e.slot=g.slot)
  order by g.slot limit 1;
 else
  v_slot:=p_slot;
  if v_slot<1 or v_slot>6 then raise exception 'Choose an orb slot from 1 to 6.'; end if;
  delete from public.swiper_equipped_orbs where user_id=v_uid and slot=v_slot;
 end if;
 insert into public.swiper_equipped_orbs(user_id,orb_id,slot) values(v_uid,p_orb_id,v_slot);
 return jsonb_build_object('equipped',true,'slot',v_slot);
end;
$function$;

create or replace function public.swiper_shop_equip_item(p_item_id text)
returns jsonb language plpgsql security definer set search_path = ''
as $function$
declare v_uid uuid:=auth.uid(); v_item public.swiper_shop_catalog%rowtype;
begin
 if v_uid is null or coalesce(((select auth.jwt())->>'is_anonymous')::boolean,false) then
  raise exception 'Sign in with an account to equip shop items.';
 end if;
 perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_uid::text,0));
 if p_item_id is null or p_item_id='' then
  update public.swiper_shop_inventory set equipped=false where user_id=v_uid;
  return jsonb_build_object('equipped',null);
 end if;
 select c.* into v_item from public.swiper_shop_catalog c
 join public.swiper_shop_inventory i on i.item_id=c.item_id and i.user_id=v_uid
 where c.item_id=p_item_id and c.active=true;
 if not found then raise exception 'You do not own that item.'; end if;
 update public.swiper_shop_inventory i set equipped=false
 from public.swiper_shop_catalog c
 where i.user_id=v_uid and i.item_id=c.item_id and c.category=v_item.category;
 update public.swiper_shop_inventory set equipped=true where user_id=v_uid and item_id=p_item_id;
 return jsonb_build_object('equipped',p_item_id,'category',v_item.category,'effect_value',v_item.effect_value);
end;
$function$;

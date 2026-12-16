-- Publish the requested repair note as a separate status-update object.
-- Keep outage_detected tied to the actual report threshold.
create or replace function private.swiper_status_outage_report_status_internal()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $function$
declare
  v_bucket bigint := floor(extract(epoch from now()) / 7200)::bigint;
  v_key text;
  v_count integer := 0;
  v_start timestamptz;
  v_end timestamptz;
begin
  v_start := to_timestamp(v_bucket * 7200);
  v_end := to_timestamp((v_bucket + 1) * 7200);
  v_key := encode(extensions.digest(lower('Swiper status outage report ' || v_bucket::text), 'sha256'), 'hex');

  select count(distinct r.user_id)::integer into v_count
  from public.swiper_community_issue_reports r
  where r.issue_key = v_key and r.created_at >= v_start and r.created_at < v_end;

  return jsonb_build_object(
    'report_count', v_count,
    'threshold', 3,
    'outage_detected', v_count >= 3,
    'window_starts_at', v_start,
    'window_ends_at', v_end,
    'status_update', jsonb_build_object(
      'status', 'fix_found',
      'message', 'Fix found! More updates soon.'
    )
  );
end;
$function$;

revoke all on function private.swiper_status_outage_report_status_internal() from public;
grant execute on function private.swiper_status_outage_report_status_internal() to anon, authenticated;

create or replace function public.swiper_status_outage_report_status()
returns jsonb
language sql
stable
security invoker
set search_path = ''
as $function$
  select private.swiper_status_outage_report_status_internal();
$function$;

revoke all on function public.swiper_status_outage_report_status() from public;
grant execute on function public.swiper_status_outage_report_status() to anon, authenticated;

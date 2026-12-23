-- Make obstacle-pass verification resilient to delayed mobile RPC delivery.
-- The game records the pass time locally; server arrival time can lag behind it.
CREATE OR REPLACE FUNCTION public.swiper_record_score_run_pass(
  p_run_id uuid,
  p_event_id bigint,
  p_pass_elapsed_ms integer
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
  v_uid uuid := auth.uid();
  v_run public.swiper_score_runs%rowtype;
  v_event public.swiper_score_run_events%rowtype;
  v_server_elapsed_ms integer;
  v_client_elapsed_ms integer;
  v_expected_pass_ms integer;
  v_lane_at_pass integer;
BEGIN
  IF v_uid IS NULL OR p_run_id IS NULL OR p_event_id IS NULL
     OR p_pass_elapsed_ms IS NULL OR p_pass_elapsed_ms < 0 OR p_pass_elapsed_ms > 21600000 THEN
    RAISE EXCEPTION 'Invalid obstacle pass.' USING errcode='22023';
  END IF;

  SELECT * INTO v_run
  FROM public.swiper_score_runs
  WHERE id = p_run_id AND user_id = v_uid
  FOR UPDATE;

  IF NOT FOUND OR v_run.status <> 'active' OR v_run.paused_at IS NOT NULL THEN
    RAISE EXCEPTION 'Active score run not found.' USING errcode='42501';
  END IF;

  SELECT * INTO v_event
  FROM public.swiper_score_run_events
  WHERE id = p_event_id AND run_id = p_run_id AND user_id = v_uid AND event_type = 'spike'
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Obstacle event not found.' USING errcode='22023';
  END IF;
  IF v_event.passed_at_ms IS NOT NULL THEN RETURN true; END IF;

  v_server_elapsed_ms := GREATEST(
    0,
    FLOOR(EXTRACT(EPOCH FROM (clock_timestamp() - v_run.started_at)) * 1000)::integer
      - v_run.paused_seconds * 1000
  );
  v_client_elapsed_ms := p_pass_elapsed_ms + 2000;
  v_expected_pass_ms := v_event.elapsed_ms + CEIL(
    GREATEST(0::numeric, COALESCE(v_event.x_pct, 103.2) - 16.6)
      / GREATEST(COALESCE(v_event.speed_pct_s, 35), 1) * 1000
  )::integer;

  -- Client pass time is the event time. The RPC may arrive late on mobile.
  IF v_client_elapsed_ms < GREATEST(0, v_event.elapsed_ms - 250)
     OR v_client_elapsed_ms > v_expected_pass_ms + 5000
     OR v_client_elapsed_ms > v_server_elapsed_ms + 2500
     OR v_server_elapsed_ms < v_expected_pass_ms - 1500 THEN
    RAISE EXCEPTION 'Obstacle pass timing could not be verified.' USING errcode='55000';
  END IF;

  SELECT lane INTO v_lane_at_pass
  FROM public.swiper_score_run_events
  WHERE run_id = p_run_id AND user_id = v_uid AND event_type = 'lane'
    AND elapsed_ms <= GREATEST(v_event.elapsed_ms + 120, v_expected_pass_ms - 250)
  ORDER BY elapsed_ms DESC, id DESC
  LIMIT 1;

  IF COALESCE(v_lane_at_pass, 0) = v_event.lane THEN
    RAISE EXCEPTION 'Obstacle was not cleared in the recorded lane.' USING errcode='55000';
  END IF;

  UPDATE public.swiper_score_run_events
  SET passed_at_ms = v_client_elapsed_ms
  WHERE id = p_event_id AND passed_at_ms IS NULL;

  RETURN true;
END
$function$;

REVOKE ALL ON FUNCTION public.swiper_record_score_run_pass(uuid,bigint,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.swiper_record_score_run_pass(uuid,bigint,integer) TO authenticated;

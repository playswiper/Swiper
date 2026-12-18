-- Remove browser access to superseded score-run obstacle RPCs.
-- The live Swiper client records obstacles through
-- swiper_record_score_run_obstacle_v3() and does not call either legacy RPC.
-- Keep the functions available to trusted server-side maintenance only.

revoke all on function public.swiper_record_score_run_obstacle(
  uuid, integer, numeric, boolean, numeric
) from public, anon, authenticated;

revoke all on function public.swiper_record_score_run_obstacle_v2(
  uuid, integer, numeric, boolean, numeric
) from public, anon, authenticated;

-- Prevent anonymous users from pulling full private score replay event/frame data.
-- Authenticated leaderboard users retain the existing replay feature.
REVOKE EXECUTE ON FUNCTION public.swiper_get_score_replay(bigint) FROM anon;
REVOKE EXECUTE ON FUNCTION public.swiper_get_score_replay_frames(bigint) FROM anon;
GRANT EXECUTE ON FUNCTION public.swiper_get_score_replay(bigint) TO authenticated;
GRANT EXECUTE ON FUNCTION public.swiper_get_score_replay_frames(bigint) TO authenticated;

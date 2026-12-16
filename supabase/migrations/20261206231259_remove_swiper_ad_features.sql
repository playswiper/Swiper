-- Remove the retired ad monetization and ad-free reward system.
-- Existing shop balances and historical transaction records are preserved.
drop function if exists public.swiper_ad_watch_mark_verified(uuid, text);
drop function if exists public.swiper_ad_watch_complete(uuid);
drop function if exists public.swiper_ad_watch_start(text);
drop function if exists public.swiper_ad_reward_status();
drop table if exists public.swiper_ad_watch_sessions;
drop table if exists public.swiper_ad_reward_state;

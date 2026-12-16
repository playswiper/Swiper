alter table public.swiper_shop_transactions
  drop constraint if exists swiper_shop_transactions_transaction_type_check;

alter table public.swiper_shop_transactions
  add constraint swiper_shop_transactions_transaction_type_check
  check (transaction_type = any (array[
    'daily_reward',
    'crate_purchase',
    'game_score',
    'radio_request',
    'emoji_sale',
    'leaderboard_entry'
  ]::text[]));

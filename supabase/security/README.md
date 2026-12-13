# Swiper security audit — 2026-11-24

Supabase project: `upghyzhawctughyojwpo`  
Repository: `playswiper/Swiper`

## Applied and verified

### Database access

- RLS is enabled on every table in the exposed `public` schema.
- No `anon` or `authenticated` table privileges remain for `TRUNCATE`, `REFERENCES`, or `TRIGGER` on public tables.
- No public-schema `SECURITY DEFINER` function is executable by the `anon` role.
- Sensitive profile columns (moderation details, block lists, login-message state, and reward-unlock flags) are no longer selectable directly by signed-in clients. Public profile fields remain selectable. Profile writes are column-scoped: clients can create their own basic profile and edit safe display/avatar fields, but cannot directly set verification, moderation, score, reward, avatar effects, or avatar presets. Tomato/crown presets remain behind the database RPC that checks the unlock flag and current #1 leaderboard position.
- Private profile state, including chat-rules acceptance, is returned through the caller-scoped `swipe_my_profile_private_state()` RPC.
- Admin moderation, admin search, and verification RPCs require the non-anonymous account in the private UUID allowlist; authorization no longer depends on an email claim.
- Client roles cannot add, edit, or delete moderator badges or shop-catalog rows.
- Multiplayer room-player table writes are not granted to client roles; stale direct insert/update policies were removed so match state changes stay behind scoped RPCs.
- The public outage-status endpoint is now a SECURITY INVOKER wrapper around an aggregate-only implementation in the non-exposed `private` schema.
- The shop crate wrapper is SECURITY INVOKER; the underlying pack-opening function performs the account and ownership checks.

### Radio abuse prevention

Browser clients are now read-only for radio database mutations. Direct client inserts to the queue and skip-vote tables are revoked; direct station and track mutations are also revoked. Radio mutations use server-side Edge Functions and service-role-only RPCs.

| Edge Function | Live version | Controls |
|---|---:|---|
| `swiper-username-login` | 6 | CAPTCHA, origin/API-key validation, IP and account throttles, hashed login audit |
| `swiper-radio-register-track` | 6 | Registered-account bearer verification, Audius metadata fetched server-side, 80 requests/IP/15 minutes, one-time empty-station initialization only |
| `swiper-radio-skip-vote` | 5 | 12 requests/IP/10 minutes, one vote per IP per track using an HMAC ID, service-only vote writes |
| `swiper-radio-advance` | 2 | 30 requests/IP/15 minutes; database verifies the expected current track and duration |

The radio queue's paid request flow remains the `radio_request_track()` RPC, which checks the registered account and charges 750 coins. The client can no longer bypass it with a direct queue insert.

All four Edge Functions are ACTIVE. `swiper-radio-register-track` uses `verify_jwt=false` because it validates the bearer token itself against Auth and rejects anonymous accounts before any service-role operation. The other endpoints validate their own request types and limits. Service-role credentials remain server-side.

### Score and reward integrity

- Direct client writes to `swipe_scores` are revoked.
- Solo practice and bot runs start with a one-use server-owned run session; the client cannot provide a score, mode, or difficulty at submission time.
- The server derives the accepted score from elapsed run time, excludes paused time, validates the registered account/profile, and consumes each run exactly once.
- Lane changes are recorded through an owner-scoped RPC with server-side throttling; score submission requires server-observed input activity proportional to run duration.
- Multiplayer results are explicitly marked non-competitive. Match scores are displayed for match resolution only and are not inserted into the competitive leaderboard or ranked progression until collision outcomes can be verified by a server simulation.
- Score insertion and rank/game-count updates happen in one database transaction; a two-second per-account cooldown limits rapid duplicate submissions.
- The old `swipe_record_game()` helper and the legacy client-supplied score RPC are not executable by client roles.
- The `swiper_score_runs` table is RLS-enabled and inaccessible to client table queries; only scoped RPCs can start, pause, resume, and submit a run.

This prevents direct REST inserts and arbitrary client-supplied score values. It does not make the browser's gameplay physics cryptographically verifiable; fully cheat-proof scoring would require a server-authoritative game simulation.

### Login audit

- Private table: `private.swiper_auth_login_audit`
- RLS enabled; only service-role audit writes are allowed.
- Account and IP identifiers are HMAC hashes, not raw usernames, emails, or IP addresses.
- Event types: success, invalid credentials, unknown account, and rate limited.
- Old records are opportunistically cleaned after 30 days.
- The audit table currently contains zero events; the new handler has not yet recorded a real login attempt during this audit.

### GitHub changes

- Signup UI minimum is 12 characters with upper/lowercase, digit, and symbol requirements; breached-password screening is also performed in the browser before signup. This is client-side validation only; the project's server-side Auth password-length setting was not changed through the available project controls.
- Chat-rules acceptance reads through the private-state RPC.
- Radio registration requires a registered account for the one-time station bootstrap; paid song requests and skip votes remain separately enforced.
- Direct voice signaling uses private Realtime channels with database policies that check active conversation membership or match-room membership.
- Security SQL is documented in [2026-11-24-hardening.sql](./2026-11-24-hardening.sql) and the [authoritative score-run migration](../migrations/20261206233318_swiper_authoritative_score_runs.sql).

## Latest Supabase Advisor report

### Security

- 0 public SECURITY DEFINER functions executable by `anon`.
- 70 SECURITY DEFINER RPCs remain executable by `authenticated` in the latest scan. These are application RPCs; their access checks must continue to be reviewed individually. Do not mass-revoke them because matchmaking, chat, calls, profiles, moderation, shop, and trades depend on them.
- Anonymous-access policy notices remain for intentionally public-read features and any guest-enabled tables. The cron extension tables no longer grant browser-role privileges.
- Leaked Password Protection remains disabled because Supabase lists it as Pro Plan and above. A browser-side Have I Been Pwned check is now present, but it is not equivalent to Supabase Auth's server-enforced leaked-password protection.

### Performance

- 0 unindexed foreign keys after adding indexes for all 15 reported constraints.
- 0 Auth/RLS initialization-plan notices after wrapping the remaining per-row auth calls in scalar subqueries.
- 53 indexes currently reported unused in the latest advisor snapshot. Newly added foreign-key indexes may remain unused until their tables receive relevant traffic; do not drop them solely from a short-window usage report.
- The two multiple-permissive-policy warnings were removed by consolidating global-chat reads and splitting moderator update-log writes from public reads.

### Health

- No Health Advisor findings.

## Not claimed as tested

The database ACLs, RLS state, Edge Function deployment states, and GitHub wiring were verified. A full browser end-to-end test of login, radio startup, skip voting, and station advancement was not performed in this audit. The new Edge Functions should be exercised from the live website and their runtime logs reviewed before calling the entire flow production-tested.

## Useful links

- [Supabase Security Advisor](https://supabase.com/dashboard/project/upghyzhawctughyojwpo/advisors/security)
- [Supabase Performance Advisor](https://supabase.com/dashboard/project/upghyzhawctughyojwpo/advisors/performance)
- [Supabase Health Advisor](https://supabase.com/dashboard/project/upghyzhawctughyojwpo/advisors/health)
- [Swiper repository](https://github.com/playswiper/Swiper)
- [Supabase password security documentation](https://supabase.com/docs/guides/auth/password-security)


## Follow-up hardening — 2026-12-06

### Multiplayer competitive scoring

- `swipe_update_match_lane()` now validates the active player and server-owned match clock, records only real lane transitions, and throttles transitions to at most one per 120 ms.
- `swipe_submit_match_score()` ignores the client-supplied score, derives the score from the server-owned match clock, and requires server-observed lane changes (at least one per 20 seconds) before accepting a competitive result.
- The legacy `swipe_use_match_attack()` endpoint is no longer executable by browser roles. It previously allowed unlimited attacks without checking the selected perk and has no active browser caller.
- This raises the cost of idle farming and client score forgery, but browser physics are still not server-simulated. Do not describe multiplayer as cheat-proof.

### Upload limits

- The public `swiper-uploads` bucket is restricted to the explicit image/video MIME allowlist and a 50 MB server-side object limit; private chat media remains in a separate private bucket.
- The level editor now accepts only MP4, WebM, Ogg, and QuickTime videos up to the bucket's 50 MB limit. Image uploads remain limited to 5 MB and an explicit raster-image allowlist. SVG/HTML uploads are not accepted.
- MIME allowlists and object-size limits are enforced by Storage; browser-side checks are only usability checks. Supabase Storage does not perform malware/content scanning for these uploads. Treat user media as untrusted and render it only in the intended image/video contexts.

### Guest data access

- Guest/anonymous JWTs are excluded from profile search, private conversations, private chat messages, chat-media reads/uploads, global chat, shop balances/transactions, and match-result history.
- Guest matchmaking and room state remain intentionally available to signed-in anonymous sessions. Room metadata is gameplay state, not private chat/profile data.

### Password policy limitation

- New password signups and password changes require 12 characters with upper/lowercase, digit, and symbol. This is client-side validation and can be bypassed by calling Auth directly.
- Supabase leaked-password protection uses Have I Been Pwned screening and is plan-gated to Pro and above. It remains disabled on this project; enable it in Auth settings after upgrading. A true server-side password strength policy must also be configured in Auth settings or an Auth hook; do not treat the client validation as a security boundary.

### Performance

- Added covering indexes for the 15 foreign keys listed by the Supabase Performance Advisor. Re-run the advisor after index creation to confirm the finding count.

### Remaining review items

- 57 authenticated SECURITY DEFINER RPCs remain a meaningful audit surface. They are not all vulnerabilities; each should continue to be reviewed by feature, especially trade transitions, wallet mutations, moderation, and room lifecycle.
- Full server-authoritative collision simulation, malware scanning, password policy configuration, and browser end-to-end multiplayer testing remain outstanding.


### Targeted SECURITY DEFINER review

- Reviewed the live trade lifecycle RPCs: request/response/cancel are participant-scoped; offer updates lock the trade and inventory rows, reserve only available quantities, and confirmation requires both participants, both offers, deterministic inventory locks, and revalidation before atomic transfer.
- Reviewed shop purchase flows: registered-account checks, server-owned prices/catalog, wallet row locks, ownership checks, and transaction ledger writes are performed inside the database transaction.
- Reviewed moderation: privileged moderation RPCs check the non-anonymous account in the private UUID allowlist; moderator table policies check moderator-badge membership.
- Reviewed matchmaking/room status: player membership is checked for status, heartbeat, lane updates, and score submission; matchmaking uses transaction-scoped advisory locks to prevent duplicate simultaneous seats.
- Revoked browser execution of the unused match-attack RPC after finding that it allowed unlimited effects without perk/cooldown validation.

## Follow-up hardening — 2026-12-13

### Score RPC access

- Revoked anon and authenticated execution on the superseded swiper_record_score_run_obstacle() and swiper_record_score_run_obstacle_v2() SECURITY DEFINER RPCs. The current website calls swiper_record_score_run_obstacle_v3(); a repository search of the live index.html found no callers of the two legacy endpoints.
- Applied as migration 20261213090000_revoke_legacy_score_obstacle_rpcs.sql.
- Verified against live Postgres privileges after applying: both legacy functions now return anon_exec=false and authenticated_exec=false; service_role access remains. The active v3 obstacle recorder and pass verifier remain executable by authenticated users.

### Targeted RPC authorization review

- swipe_submit_score(uuid): requires a non-anonymous authenticated user, locks a run belonging to that user, requires an active/unpaused run and recorded input activity, checks the user's eligible profile, derives the score server-side, and consumes the run before leaderboard insertion.
- swipe_submit_match_score(uuid,integer): requires the caller to be a participant, ignores the client-supplied score, and returns the server-maintained match status. Multiplayer results are still not competitive leaderboard scores.
- swipe_admin_moderate_uuid(...) and swipe_admin_search_uuid(uuid): reject anonymous sessions and require the configured admin email claim. These remain callable by the authenticated role, but their internal authorization checks are mandatory. A future improvement is to replace email-only admin identification with a stable allowlisted Auth user UUID and enforce MFA for privileged admin accounts.
- swipe_submit_tournament_score(uuid,integer) is not executable by either anon or authenticated; it is not a browser-callable scoring route.
- The active obstacle-recording and pass-verification RPCs remain authenticated because the live game uses them. They are scoped to the caller's active run and validate event timing/state, but obstacle creation is still client-reported. A truly authoritative anti-cheat design needs server-simulated obstacle spawning/physics; do not claim current solo or multiplayer physics are cheat-proof.
- The current Advisor's six anon-callable SECURITY DEFINER findings are replay-read endpoints: published Practice replays, leaderboard score replays, and match replays. Published Practice replay access is backed by the explicit public-replay table; score replays are tied to public leaderboard score IDs; match replay access checks participant membership or an existing Quick Play score. These are intentionally public/read-only features, not score-write or admin endpoints. Keep them public only while those product visibility rules remain intended.

### Leaked-password protection — intentionally deferred

- Leaked Password Protection remains disabled because the required Supabase plan upgrade has an ongoing cost that the project is not taking on.
- This is a documented, accepted limitation—not an enabled control. Users should use unique passwords and avoid reusing passwords exposed in other breaches.
- Client-side password-strength checks are not a substitute for server-side Auth enforcement or Have I Been Pwned screening.


## Follow-up hardening — 2026-12-13 (continued)

### Free breached-password screening

- The GitHub-hosted Swiper client now checks new password signups, generated passwords used for passkey-account creation, and password changes against Have I Been Pwned's free Pwned Passwords range API.
- The password is SHA-1 hashed locally; only the first five hexadecimal hash characters are sent. The full hash suffix is compared locally against the returned range. The raw password and full hash are never sent to HIBP.
- Requests use the API's Add-Padding header, no credentials, no referrer, and no-store caching. The check runs only after the user finishes entering the password, not on every keystroke.
- A password found in the corpus is rejected. If the service is unavailable or times out, signup/password change is stopped with a retry message rather than silently skipping the check.
- Password sign-in is not blocked for existing users. The check is a client-side deterrent only: a modified client or direct Auth API request can bypass it. Supabase's built-in server-side Leaked Password Protection remains disabled because its Pro-plan cost is not being accepted.

### Admin identity

- Replaced email-claim authorization with a private `private.swiper_admin_allowlist` table keyed by the administrator's Auth user UUID.
- Added `private.is_swiper_admin()`, a fixed-search-path SECURITY DEFINER helper that returns only a boolean and checks the non-anonymous Auth user against the private allowlist.
- Updated admin moderation, admin search, username-based moderation, verification protection, and verification RPCs to use the helper.
- Updated title-award, user-title, and admin-announcement RLS policies to use the same helper. The private allowlist table has RLS enabled and no browser table privileges; anonymous users cannot execute the helper.
- Verified: one allowlisted administrator; zero remaining email-based checks in the five privileged functions; all five use the UUID helper; `anon` cannot execute the helper and `authenticated` can.

### Anonymous account isolation

- Lobby room reads/creation, tournament reads, and personal shop-inventory reads now reject Supabase anonymous Auth users even though those users inherit the `authenticated` Postgres role.
- The `cron` schema has no `USAGE` privilege for `PUBLIC`, `anon`, or `authenticated`, so its job tables are not reachable through the Data API. These are internal scheduler metadata, not browser APIs.
- Public update-log reads and other intentionally public features remain available. Anonymous report submission and report-history reads are now denied; only registered accounts can submit reports and read their own.

### GitHub implementation

- `index.html`: free HIBP check added to password signup, passkey-account creation, and password changes; signup guidance now consistently says 12 characters.
- `supabase/migrations/20261213100000_restrict_anonymous_lobby_and_internal_access.sql`
- `supabase/migrations/20261213110000_use_private_admin_uuid_allowlist.sql`
- The migrations were applied to the live Supabase project and separately committed to GitHub. The GitHub admin migration seeds the allowlist from the current admin email at migration time and does not hardcode the administrator UUID.



## Follow-up hardening — 2026-12-13 (least-privilege grants)

- Removed direct client write privileges that had no matching RLS write policy and were not used by the live frontend:
  - `swiper_known_outages`: browser roles are read-only; outage creation and resolution remain privileged operations.
  - `swipe_reports`: authenticated users can still submit reports and read their own reports, but cannot directly edit or delete submitted reports.
  - `swiper_global_chat_messages`: registered users can still read, send, and delete their own messages; direct UPDATE is revoked.
  - `swiper_admin_announcements`: public reads, administrator inserts, and administrator deletes remain; direct UPDATE is revoked.
- Added migration `20261213120000_lock_down_unused_client_privileges.sql` for those existing-table grant changes.
- Changed default privileges for objects created by the `postgres` migration role in the exposed `public` schema: future tables, sequences, and functions no longer automatically grant browser access to `anon` or `authenticated`. New client-facing objects must explicitly grant only the operations they need.
- The Supabase-managed `supabase_admin` role has separate default ACLs that still grant browser privileges. The connected migration role cannot alter that role's default privileges (Postgres rejected the attempt with permission denied), so this is an explicitly documented remaining limitation—not represented as fixed. Existing tables and RPCs were not broadly revoked to avoid breaking Swiper.
- Live privilege verification confirmed: `swipe_reports` retains authenticated SELECT/INSERT only; `swiper_known_outages` retains public SELECT only; `swiper_global_chat_messages` retains authenticated SELECT/INSERT/DELETE but no UPDATE; `swiper_admin_announcements` retains SELECT/INSERT/DELETE but no UPDATE.
- Added `20261213121000_revoke_postgres_default_browser_privileges.sql` for the successful default-privilege change. The corresponding migration was applied successfully.
- Re-audited all 103 `SECURITY DEFINER` functions in `public`: all 103 have a fixed `search_path` setting. The remaining function-advisor warnings are not automatically treated as vulnerabilities; each RPC needs its own caller/ownership and client-usage review.


## Follow-up hardening — 2026-12-13 (SECURITY DEFINER authorization review)

- Re-reviewed the live public-schema SECURITY DEFINER RPC surface: 70 functions are executable by `authenticated`; six replay-read RPCs are also intentionally executable by `anon`. All 71 have an explicitly pinned `search_path`.
- The six anonymous replay endpoints remain read-only and are scoped to published Practice replays, public leaderboard score replays, or match replays that have a public Quick Play score / participant relationship. They are not score-write or moderation endpoints.
- Fixed a gap where Online Lobby RPCs bypassed the direct-table RLS restrictions: `swipe_lobby_create()`, `swipe_lobby_join()`, and `swipe_lobby_list()` now reject anonymous Auth sessions. Guest Quick Play remains separate and available through its dedicated matchmaking flow.
- Fixed `swipe_update_match_lane()` so it verifies that the caller is a player in the target room before invoking server-side collision processing. Previously, a signed-in user who was not in a room could trigger that processing by supplying a room ID.
- Live verification confirmed all three lobby RPCs contain the anonymous-session guard, the lane-update RPC contains the membership guard, and simulated anonymous JWT calls to lobby list/create/join are rejected before any lobby mutation.
- No broad function revokes were applied: the remaining authenticated RPCs implement the game's account-scoped profile, lobby, chat, replay, shop, trade, and score workflows. Continue to keep their per-user ownership and membership checks in place.
- Applied live as Supabase migration `harden_online_lobby_and_match_rpc_authorization`; repository migration: [20261213162155_harden_online_lobby_and_match_rpc_authorization.sql](../migrations/20261213162155_harden_online_lobby_and_match_rpc_authorization.sql).


## Follow-up hardening — 2026-12-13 (report abuse controls)

- Updated `swipe_reports_insert_self` and `swipe_reports_read_own` so Supabase anonymous Auth sessions cannot submit or read reports. Anonymous Auth users inherit the Postgres `authenticated` role, so the role clause alone was insufficient.
- Registered users can still submit reports for their own account and read only their own reports. Client-side UPDATE and DELETE remain revoked; report review/moderation stays privileged.
- Verified the live policies include both the `auth.uid()` ownership predicate and the JWT `is_anonymous = false` check.
- Applied live as migration `deny_anonymous_swipe_reports`; repository migration: [20261213162617_deny_anonymous_swipe_reports.sql](../migrations/20261213162617_deny_anonymous_swipe_reports.sql).
- Public admin announcements and update logs remain publicly readable by design; the Advisor's anonymous-access notices for those public read features are not treated as private-data leaks.


## Follow-up hardening — 2026-12-13 (inventory equipment concurrency)

- Added a per-user transaction-scoped advisory lock to `swiper_orb_equip` and `swiper_shop_equip_item`.
- This serializes equipment mutations for one account, preventing overlapping requests from racing slot selection or category replacement. Locks are released automatically at transaction end.
- Preserved the existing account ownership checks, anonymous-session rejection, orb trade-reservation check, six-slot limit, and item-category behavior.
- Verified both functions contain the lock, retain fixed empty `search_path`, remain executable by authenticated users, and are not executable by anon.
- Live migration: [20261213173000_serialize_inventory_equipment_updates.sql](../migrations/20261213173000_serialize_inventory_equipment_updates.sql).


## Follow-up hardening — 2026-12-13 (private trigger RPC privileges)

- Revoked direct execution by `PUBLIC`, `anon`, and `authenticated` on six private SECURITY DEFINER trigger functions: forum safety enforcement, global-chat enforcement, shop-wallet initialization, community-issue detection/report preparation, and public-directory synchronization.
- These routines remain attached to their existing database triggers; PostgreSQL continues invoking them through those triggers, while browser roles cannot call the routines directly.
- Kept `private.is_swiper_admin()` executable by authenticated users because existing RLS policies and privileged RPCs depend on it. Kept the internal outage-status helper executable by anon/authenticated because the public status wrapper calls it.
- Live verification confirmed all six functions remain attached to triggers and now report `anon_execute=false` and `authenticated_execute=false`. Admin policy helper and status wrapper dependencies remain executable.
- Supabase Security Advisor still reports RLS disabled on `private.swipe_admin_search_limits`, `private.swiper_quick_words`, and `private.redeem_rate_limits`. I did not blindly enable RLS: the advisor warns that doing so without appropriate policies will block legitimate access. Current live grants show browser roles have no SELECT/INSERT/UPDATE/DELETE privileges on these tables; the remaining work is to define and test least-privilege policies or isolate them behind backend-only routines.


## Supabase full review — 2026-12-13 (replay indexes and anonymous title access)

- Removed the duplicate `(run_id, elapsed_ms, id)` index from `public.swiper_score_run_events`.
- Added indexes for `user_id` foreign keys on `swiper_match_replay_events`, `swiper_score_run_events`, and `swiper_score_run_frames` to improve user-delete cascades and joins.
- Changed `swipe_titles_read_all` so anonymous Auth sessions cannot read the title catalog; registered authenticated users retain read access.
- Live migration: `20261213182829_remove_duplicate_replay_index_and_harden_fk_indexes`. Its verification block checks duplicate-index removal and the three FK indexes.
- The remaining anonymous-access advisor findings are intentional or require separate review: cron schema policies are not exposed to browser roles; public announcement and update-log reads are public content; the swipe-user-title policies already include ownership/admin checks and reject anonymous JWTs.
- The six anonymous replay-read SECURITY DEFINER RPCs are intentionally used for public replay viewing. Do not revoke them without changing that feature's access model.
- Seven RLS-enabled/no-policy tables remain default-deny, with browser table privileges absent. These include replay event/frame storage and private administrative/operational tables; no blanket policies were added.
- Supabase still reports 70 authenticated-callable SECURITY DEFINER functions. They require per-function caller/ownership validation; revoking them in bulk would break active gameplay, chat, shop, calls, and replay workflows.
- The unused-index advisor currently reports many indexes as unused. They were not dropped: this is a live feature-heavy application, and advisor usage counters can reset or fail to reflect infrequent but important paths. Remove only after workload/retention review.
- Leaked Password Protection remains plan-limited. The client-side Have I Been Pwned check is only a defense-in-depth deterrent, not a server-side replacement.


## Additional RPC hardening — 2026-12-13 (trade expiry)

- Revoked browser execution on `public.swiper_trade_cleanup_expired()`. It was a SECURITY DEFINER maintenance wrapper callable by any registered account, but no client call is needed: the active postgres-owned `swiper-expire-trades` cron job runs `swiper_private.expire_trades()` every minute directly.
- Kept the cron job unchanged and active. The live migration verifies both that browser execution is revoked and that the scheduled database job still exists and is active.


## Additional RPC hardening — 2026-12-13 (anonymous account checks)

- Added explicit anonymous-Auth rejection to `swipe_ack_login_message()` and `swipe_cleanup_challenges()`. Both functions already scoped changes to the caller's own profile/challenge rows, but anonymous Auth sessions inherit the Postgres `authenticated` role; the explicit JWT check now makes the account requirement unambiguous.
- Verified live: both functions still allow registered authenticated users, deny `anon` role execution, and contain the anonymous-session guard.
- Applied live as migration `restrict_anonymous_login_ack_and_challenge_cleanup`; repository migration: [20261213190000_restrict_anonymous_login_ack_and_challenge_cleanup.sql](../migrations/20261213190000_restrict_anonymous_login_ack_and_challenge_cleanup.sql).
- Continued review of the remaining authenticated SECURITY DEFINER functions found that guest Quick Play and guest match-room status/heartbeat are intentional; those were not disabled. The six anonymous replay-read functions also remain intentionally public. The remaining Advisor count is not a count of confirmed vulnerabilities.

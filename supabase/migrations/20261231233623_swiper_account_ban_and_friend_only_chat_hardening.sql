CREATE SCHEMA IF NOT EXISTS private;

CREATE OR REPLACE FUNCTION private.swiper_account_is_active()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT auth.uid() IS NOT NULL
    AND NOT COALESCE((auth.jwt()->>'is_anonymous')::boolean, false)
    AND EXISTS (
      SELECT 1
      FROM auth.users AS u
      JOIN public.swipe_profiles AS p ON p.id = u.id
      WHERE u.id = auth.uid()
        AND COALESCE(u.is_anonymous, false) = false
        AND (u.banned_until IS NULL OR u.banned_until <= now())
        AND COALESCE(p.is_deleted, true) = false
        AND (
          COALESCE(p.is_banned, false) = false
          OR (p.banned_until IS NOT NULL AND p.banned_until <= now())
        )
    );
$function$;

CREATE OR REPLACE FUNCTION private.swiper_is_accepted_friend(p_other_user_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT p_other_user_id IS NOT NULL
    AND p_other_user_id <> auth.uid()
    AND private.swiper_account_is_active()
    AND EXISTS (
      SELECT 1
      FROM public.swipe_friend_requests AS fr
      JOIN auth.users AS u
        ON u.id = CASE
          WHEN fr.requester_id = auth.uid() THEN fr.recipient_id
          ELSE fr.requester_id
        END
      JOIN public.swipe_profiles AS p ON p.id = u.id
      WHERE fr.status = 'accepted'
        AND (
          (fr.requester_id = auth.uid() AND fr.recipient_id = p_other_user_id)
          OR (fr.requester_id = p_other_user_id AND fr.recipient_id = auth.uid())
        )
        AND COALESCE(u.is_anonymous, false) = false
        AND (u.banned_until IS NULL OR u.banned_until <= now())
        AND COALESCE(p.is_deleted, true) = false
        AND (
          COALESCE(p.is_banned, false) = false
          OR (p.banned_until IS NOT NULL AND p.banned_until <= now())
        )
        AND NOT EXISTS (
          SELECT 1
          FROM public.swipe_blocks AS b
          WHERE (b.blocker_id = auth.uid() AND b.blocked_id = p_other_user_id)
             OR (b.blocked_id = auth.uid() AND b.blocker_id = p_other_user_id)
        )
    );
$function$;

CREATE OR REPLACE FUNCTION private.swiper_can_chat_conversation(p_conversation_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT private.swiper_account_is_active()
    AND EXISTS (
      SELECT 1
      FROM public.swipe_conversation_members AS self_member
      WHERE self_member.conversation_id = p_conversation_id
        AND self_member.user_id = auth.uid()
        AND self_member.left_at IS NULL
    )
    AND NOT EXISTS (
      SELECT 1
      FROM public.swipe_conversation_members AS other_member
      WHERE other_member.conversation_id = p_conversation_id
        AND other_member.left_at IS NULL
        AND other_member.user_id <> auth.uid()
        AND NOT private.swiper_is_accepted_friend(other_member.user_id)
    );
$function$;

CREATE OR REPLACE FUNCTION private.swiper_can_read_chat_media(p_object_name text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT private.swiper_account_is_active()
    AND (
      (storage.foldername(p_object_name))[1] = auth.uid()::text
      OR EXISTS (
        SELECT 1
        FROM public.swipe_messages AS sm
        WHERE sm.media_path = p_object_name
          AND private.swiper_can_chat_conversation(sm.conversation_id)
      )
    );
$function$;

REVOKE ALL ON FUNCTION private.swiper_account_is_active() FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION private.swiper_is_accepted_friend(uuid) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION private.swiper_can_chat_conversation(uuid) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION private.swiper_can_read_chat_media(text) FROM PUBLIC, anon;
GRANT USAGE ON SCHEMA private TO authenticated;
GRANT EXECUTE ON FUNCTION private.swiper_account_is_active() TO authenticated;
GRANT EXECUTE ON FUNCTION private.swiper_is_accepted_friend(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION private.swiper_can_chat_conversation(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION private.swiper_can_read_chat_media(text) TO authenticated;

CREATE OR REPLACE FUNCTION private.swiper_guard_account_write()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_uid uuid := auth.uid();
  v_conversation_id uuid;
  v_new jsonb := to_jsonb(NEW);
  v_old jsonb := to_jsonb(OLD);
BEGIN
  IF v_uid IS NULL THEN
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
  END IF;

  -- Anonymous users can still join ordinary guest Quick Play rooms.
  IF TG_TABLE_NAME IN ('swipe_rooms', 'swipe_room_players')
     AND COALESCE((auth.jwt()->>'is_anonymous')::boolean, false) THEN
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
  END IF;

  -- JSON access is safe across all guarded tables, including those without status.
  IF TG_TABLE_NAME = 'swipe_group_call_members'
     AND TG_OP = 'UPDATE'
     AND v_new->>'user_id' = v_uid::text
     AND v_new->>'status' = 'left'
     AND (v_new - ARRAY['status','updated_at'])
         = (v_old - ARRAY['status','updated_at']) THEN
    RETURN NEW;
  END IF;

  IF TG_TABLE_NAME = 'swipe_group_calls'
     AND TG_OP = 'UPDATE'
     AND v_new->>'created_by' = v_uid::text
     AND v_new->>'status' = 'ended'
     AND (v_new - ARRAY['status','ended_at'])
         = (v_old - ARRAY['status','ended_at']) THEN
    RETURN NEW;
  END IF;

  IF TG_TABLE_NAME = 'swipe_call_sessions'
     AND TG_OP = 'UPDATE'
     AND v_new->>'status' = 'ended'
     AND (
       v_new->>'caller_id' = v_uid::text
       OR v_new->>'recipient_id' = v_uid::text
     )
     AND (v_new - ARRAY['status','ended_at','updated_at'])
         = (v_old - ARRAY['status','ended_at','updated_at']) THEN
    RETURN NEW;
  END IF;

  IF NOT private.swiper_account_is_active() THEN
    RAISE EXCEPTION 'Your Swiper account is restricted or cannot perform this action.'
      USING errcode = '42501';
  END IF;

  IF TG_TABLE_NAME = 'swipe_messages' THEN
    v_conversation_id := NULLIF(v_new->>'conversation_id','')::uuid;
  ELSIF TG_TABLE_NAME IN ('swipe_call_requests', 'swipe_call_sessions', 'swipe_group_calls') THEN
    v_conversation_id := NULLIF(v_new->>'conversation_id','')::uuid;
  ELSIF TG_TABLE_NAME = 'swipe_group_call_members' THEN
    SELECT c.conversation_id
      INTO v_conversation_id
    FROM public.swipe_group_calls AS c
    WHERE c.id = NULLIF(v_new->>'call_id','')::uuid;
  END IF;

  IF v_conversation_id IS NOT NULL
     AND NOT private.swiper_can_chat_conversation(v_conversation_id) THEN
    RAISE EXCEPTION 'Private chat and calls are available only with active accepted friends.'
      USING errcode = '42501';
  END IF;

  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$function$;
REVOKE ALL ON FUNCTION private.swiper_guard_account_write() FROM PUBLIC, anon, authenticated;

DO $migration$
DECLARE
  v_table text;
BEGIN
  FOREACH v_table IN ARRAY ARRAY[
    'swipe_scores',
    'swiper_shop_wallets',
    'swiper_shop_transactions',
    'swiper_shop_crates',
    'swiper_shop_inventory',
    'swiper_orb_inventory',
    'swiper_equipped_orbs',
    'swiper_trades',
    'swiper_trade_items',
    'swiper_trade_notifications',
    'swiper_score_runs',
    'swiper_score_run_events',
    'swiper_levels',
    'swipe_messages',
    'swipe_conversations',
    'swipe_friend_requests',
    'swipe_rooms',
    'swipe_room_players',
    'swipe_call_requests',
    'swipe_call_sessions',
    'swipe_group_calls',
    'swipe_group_call_members'
  ] LOOP
    EXECUTE format(
      'DROP TRIGGER IF EXISTS swiper_account_write_guard ON public.%I',
      v_table
    );
    EXECUTE format(
      'CREATE TRIGGER swiper_account_write_guard
       BEFORE INSERT OR UPDATE OR DELETE ON public.%I
       FOR EACH ROW EXECUTE FUNCTION private.swiper_guard_account_write()',
      v_table
    );
  END LOOP;
END;
$migration$;

CREATE INDEX IF NOT EXISTS swipe_friend_requests_accepted_pair_idx
  ON public.swipe_friend_requests (requester_id, recipient_id)
  WHERE status = 'accepted';

CREATE OR REPLACE FUNCTION public.swipe_start_conversation(
  p_kind text,
  p_name text,
  p_member_ids uuid[]
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_id uuid;
  v_target uuid;
  v_member uuid;
BEGIN
  IF auth.uid() IS NULL OR COALESCE((auth.jwt()->>'is_anonymous')::boolean, false) THEN
    RAISE EXCEPTION 'Sign in with an account to start a chat.';
  END IF;

  IF NOT private.swiper_account_is_active() THEN
    RAISE EXCEPTION 'Your Swiper account is restricted or cannot start a chat.'
      USING errcode = '42501';
  END IF;

  IF p_kind NOT IN ('direct','group') THEN
    RAISE EXCEPTION 'Invalid chat type.';
  END IF;
  IF p_kind = 'direct' AND COALESCE(array_length(p_member_ids,1),0) <> 1 THEN
    RAISE EXCEPTION 'A direct chat needs one other player.';
  END IF;
  IF p_kind = 'group' AND COALESCE(array_length(p_member_ids,1),0) < 2 THEN
    RAISE EXCEPTION 'A group chat needs at least two other players.';
  END IF;
  IF COALESCE(array_length(p_member_ids,1),0) > 15 THEN
    RAISE EXCEPTION 'A chat can have at most 16 members.';
  END IF;
  IF auth.uid() = ANY(p_member_ids) THEN
    RAISE EXCEPTION 'Do not add yourself as another member.';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM unnest(p_member_ids) AS invited(user_id)
    WHERE NOT private.swiper_is_accepted_friend(invited.user_id)
  ) THEN
    RAISE EXCEPTION 'You can start chats only with active players who accepted your friend request.'
      USING errcode = '42501';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM public.swipe_blocks AS b
    WHERE (
      b.blocker_id = auth.uid()
      AND b.blocked_id = ANY(p_member_ids)
    ) OR (
      b.blocked_id = auth.uid()
      AND b.blocker_id = ANY(p_member_ids)
    )
  ) THEN
    RAISE EXCEPTION 'A blocked player cannot be added to this chat.';
  END IF;

  IF p_kind = 'direct' THEN
    v_target := p_member_ids[1];
    SELECT c.id INTO v_id
    FROM public.swipe_conversations AS c
    WHERE c.kind = 'direct'
      AND EXISTS (
        SELECT 1 FROM public.swipe_conversation_members AS a
        WHERE a.conversation_id = c.id
          AND a.user_id = auth.uid()
          AND a.left_at IS NULL
      )
      AND EXISTS (
        SELECT 1 FROM public.swipe_conversation_members AS b
        WHERE b.conversation_id = c.id
          AND b.user_id = v_target
          AND b.left_at IS NULL
      )
      AND (
        SELECT count(*)
        FROM public.swipe_conversation_members AS n
        WHERE n.conversation_id = c.id AND n.left_at IS NULL
      ) = 2
    LIMIT 1;
    IF v_id IS NOT NULL THEN
      RETURN v_id;
    END IF;
  END IF;

  INSERT INTO public.swipe_conversations(kind,name,created_by)
  VALUES (
    p_kind,
    NULLIF(LEFT(TRIM(COALESCE(p_name,'')),50),''),
    auth.uid()
  )
  RETURNING id INTO v_id;

  INSERT INTO public.swipe_conversation_members(conversation_id,user_id)
  VALUES (v_id,auth.uid());

  FOREACH v_member IN ARRAY p_member_ids LOOP
    INSERT INTO public.swipe_conversation_members(conversation_id,user_id)
    VALUES (v_id,v_member);
  END LOOP;

  RETURN v_id;
END;
$function$;

-- Restrictive policies are additive: they AND with existing member/block policies.
DROP POLICY IF EXISTS swiper_messages_active_friends_select ON public.swipe_messages;
CREATE POLICY swiper_messages_active_friends_select
  ON public.swipe_messages AS RESTRICTIVE
  FOR SELECT TO authenticated
  USING (private.swiper_can_chat_conversation(conversation_id));

DROP POLICY IF EXISTS swiper_messages_active_friends_insert ON public.swipe_messages;
CREATE POLICY swiper_messages_active_friends_insert
  ON public.swipe_messages AS RESTRICTIVE
  FOR INSERT TO authenticated
  WITH CHECK (private.swiper_can_chat_conversation(conversation_id));

DROP POLICY IF EXISTS swiper_conversations_active_friends_select ON public.swipe_conversations;
CREATE POLICY swiper_conversations_active_friends_select
  ON public.swipe_conversations AS RESTRICTIVE
  FOR SELECT TO authenticated
  USING (private.swiper_can_chat_conversation(id));

DROP POLICY IF EXISTS swiper_conversations_active_friends_update ON public.swipe_conversations;
CREATE POLICY swiper_conversations_active_friends_update
  ON public.swipe_conversations AS RESTRICTIVE
  FOR UPDATE TO authenticated
  USING (private.swiper_can_chat_conversation(id))
  WITH CHECK (private.swiper_can_chat_conversation(id));

DROP POLICY IF EXISTS swiper_conversation_members_active_friends_select ON public.swipe_conversation_members;
CREATE POLICY swiper_conversation_members_active_friends_select
  ON public.swipe_conversation_members AS RESTRICTIVE
  FOR SELECT TO authenticated
  USING (private.swiper_can_chat_conversation(conversation_id));

DROP POLICY IF EXISTS swiper_call_requests_active_friends_select ON public.swipe_call_requests;
CREATE POLICY swiper_call_requests_active_friends_select
  ON public.swipe_call_requests AS RESTRICTIVE
  FOR SELECT TO authenticated
  USING (private.swiper_can_chat_conversation(conversation_id));

DROP POLICY IF EXISTS swiper_call_requests_active_friends_insert ON public.swipe_call_requests;
CREATE POLICY swiper_call_requests_active_friends_insert
  ON public.swipe_call_requests AS RESTRICTIVE
  FOR INSERT TO authenticated
  WITH CHECK (private.swiper_can_chat_conversation(conversation_id));

DROP POLICY IF EXISTS swiper_call_requests_active_friends_update ON public.swipe_call_requests;
CREATE POLICY swiper_call_requests_active_friends_update
  ON public.swipe_call_requests AS RESTRICTIVE
  FOR UPDATE TO authenticated
  USING (private.swiper_can_chat_conversation(conversation_id))
  WITH CHECK (private.swiper_can_chat_conversation(conversation_id));

DROP POLICY IF EXISTS swiper_call_sessions_active_friends_select ON public.swipe_call_sessions;
CREATE POLICY swiper_call_sessions_active_friends_select
  ON public.swipe_call_sessions AS RESTRICTIVE
  FOR SELECT TO authenticated
  USING (private.swiper_can_chat_conversation(conversation_id));

DROP POLICY IF EXISTS swiper_call_sessions_active_friends_insert ON public.swipe_call_sessions;
CREATE POLICY swiper_call_sessions_active_friends_insert
  ON public.swipe_call_sessions AS RESTRICTIVE
  FOR INSERT TO authenticated
  WITH CHECK (private.swiper_can_chat_conversation(conversation_id));

DROP POLICY IF EXISTS swiper_call_sessions_active_friends_update ON public.swipe_call_sessions;
CREATE POLICY swiper_call_sessions_active_friends_update
  ON public.swipe_call_sessions AS RESTRICTIVE
  FOR UPDATE TO authenticated
  USING (
    private.swiper_can_chat_conversation(conversation_id)
    OR caller_id = auth.uid()
    OR recipient_id = auth.uid()
  )
  WITH CHECK (
    private.swiper_can_chat_conversation(conversation_id)
    OR (
      status = 'ended'
      AND (caller_id = auth.uid() OR recipient_id = auth.uid())
    )
  );

DROP POLICY IF EXISTS swiper_group_calls_active_friends_select ON public.swipe_group_calls;
CREATE POLICY swiper_group_calls_active_friends_select
  ON public.swipe_group_calls AS RESTRICTIVE
  FOR SELECT TO authenticated
  USING (private.swiper_can_chat_conversation(conversation_id));

DROP POLICY IF EXISTS swiper_group_call_members_active_friends_select ON public.swipe_group_call_members;
CREATE POLICY swiper_group_call_members_active_friends_select
  ON public.swipe_group_call_members AS RESTRICTIVE
  FOR SELECT TO authenticated
  USING (
    EXISTS (
      SELECT 1
      FROM public.swipe_group_calls AS c
      WHERE c.id = call_id
        AND private.swiper_can_chat_conversation(c.conversation_id)
    )
  );

DROP POLICY IF EXISTS swiper_uploads_active_account_insert ON storage.objects;
CREATE POLICY swiper_uploads_active_account_insert
  ON storage.objects AS RESTRICTIVE
  FOR INSERT TO authenticated
  WITH CHECK (
    bucket_id NOT IN ('swiper-uploads','swiper-chat-media')
    OR private.swiper_account_is_active()
  );

DROP POLICY IF EXISTS swiper_uploads_active_account_update ON storage.objects;
CREATE POLICY swiper_uploads_active_account_update
  ON storage.objects AS RESTRICTIVE
  FOR UPDATE TO authenticated
  USING (
    bucket_id NOT IN ('swiper-uploads','swiper-chat-media')
    OR private.swiper_account_is_active()
  )
  WITH CHECK (
    bucket_id NOT IN ('swiper-uploads','swiper-chat-media')
    OR private.swiper_account_is_active()
  );

DROP POLICY IF EXISTS swiper_chat_media_active_friend_read ON storage.objects;
CREATE POLICY swiper_chat_media_active_friend_read
  ON storage.objects AS RESTRICTIVE
  FOR SELECT TO authenticated
  USING (
    bucket_id <> 'swiper-chat-media'
    OR private.swiper_can_read_chat_media(name)
  );

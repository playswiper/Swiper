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
    AND EXISTS (
      SELECT 1
      FROM public.swipe_conversations AS c
      WHERE c.id = p_conversation_id
        AND (
          (
            c.kind = 'direct'
            AND NOT EXISTS (
              SELECT 1
              FROM public.swipe_conversation_members AS other_member
              WHERE other_member.conversation_id = c.id
                AND other_member.left_at IS NULL
                AND other_member.user_id <> auth.uid()
                AND NOT private.swiper_is_accepted_friend(other_member.user_id)
            )
          )
          OR (
            c.kind = 'group'
            AND (
              c.created_by = auth.uid()
              OR private.swiper_is_accepted_friend(c.created_by)
            )
          )
        )
    );
$function$;
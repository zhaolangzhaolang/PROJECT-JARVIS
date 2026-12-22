import unittest

from jarvis_core.conversation_session import (
    ConversationSession, ConversationSessionError,
)


class ConversationSessionTests(unittest.TestCase):
    def test_turn_is_staged_then_committed_as_user_assistant_pair(self):
        session = ConversationSession("session-1")
        turn = session.begin_turn("Hello")
        self.assertEqual([(m.source, m.content) for m in turn.messages],
                         [("user", "Hello")])
        self.assertTrue(session.snapshot.pending_turn)
        self.assertEqual(session.snapshot.message_count, 0)

        snapshot = session.commit_turn(turn.turn_id, "Hello. I am JARVIS.")
        self.assertEqual(snapshot.revision, 1)
        self.assertEqual(snapshot.message_count, 2)
        self.assertFalse(snapshot.pending_turn)
        self.assertEqual(
            [(m.source, m.content) for m in session.history_messages()],
            [("user", "Hello"), ("assistant_history", "Hello. I am JARVIS.")],
        )

    def test_next_turn_receives_bounded_prior_context(self):
        session = ConversationSession("session-2")
        first = session.begin_turn("First")
        session.commit_turn(first.turn_id, "Reply one")
        second = session.begin_turn("Second")
        self.assertEqual(
            [(m.source, m.content) for m in second.messages],
            [("user", "First"), ("assistant_history", "Reply one"), ("user", "Second")],
        )
        session.abort_turn(second.turn_id)

    def test_only_one_pending_turn_and_invalid_tokens_are_rejected(self):
        session = ConversationSession("session-3")
        turn = session.begin_turn("Hello")
        with self.assertRaisesRegex(ConversationSessionError, "ALREADY_PENDING"):
            session.begin_turn("Another")
        with self.assertRaisesRegex(ConversationSessionError, "TOKEN_INVALID"):
            session.commit_turn("other", "No")
        session.abort_turn(turn.turn_id)
        replacement = session.begin_turn("Replacement")
        with self.assertRaisesRegex(ConversationSessionError, "TOKEN_INVALID"):
            session.commit_turn(turn.turn_id, "Stale response")
        session.abort_turn(replacement.turn_id)
        self.assertEqual(session.snapshot.revision, 0)
        self.assertEqual(session.history_messages(), ())

    def test_failed_turn_can_be_aborted_without_partial_history(self):
        session = ConversationSession("session-4")
        turn = session.begin_turn("Do not retain if inference fails")
        session.abort_turn(turn.turn_id)
        self.assertEqual(session.snapshot.message_count, 0)
        self.assertFalse(session.snapshot.pending_turn)

    def test_message_count_and_utf8_byte_limits_fail_closed(self):
        session = ConversationSession("session-5", max_messages=2, max_input_bytes=8)
        turn = session.begin_turn("Hi")
        with self.assertRaisesRegex(ConversationSessionError, "INPUT_LIMIT"):
            session.commit_turn(turn.turn_id, "回复太长")
        session.abort_turn(turn.turn_id)
        turn = session.begin_turn("Hi")
        session.commit_turn(turn.turn_id, "OK")
        with self.assertRaisesRegex(ConversationSessionError, "MESSAGE_LIMIT"):
            session.begin_turn("Again")

    def test_invalid_inputs_and_session_limits_are_rejected(self):
        with self.assertRaises(ValueError):
            ConversationSession("")
        with self.assertRaises(ValueError):
            ConversationSession("x", max_messages=1)
        session = ConversationSession("session-6")
        for value in ("", "   ", None, object()):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ConversationSessionError, "USER_MESSAGE_INVALID"):
                    session.begin_turn(value)


if __name__ == "__main__":
    unittest.main()

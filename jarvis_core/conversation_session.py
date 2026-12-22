"""Bounded, process-local conversation sessions owned by the JARVIS Core.

A turn is staged before inference and committed only after Core validates the
assistant response. Failed turns can be aborted; partial turns never enter history.
This module performs no persistence, provider calls, network I/O, or tool execution.
"""
from __future__ import annotations

from dataclasses import dataclass
import threading
import secrets

from .inference_request_builder import UntrustedInferenceMessage


class ConversationSessionError(RuntimeError):
    """Stable session contract failure."""


@dataclass(frozen=True, slots=True)
class ConversationTurn:
    turn_id: str
    revision: int
    messages: tuple[UntrustedInferenceMessage, ...]


@dataclass(frozen=True, slots=True)
class ConversationSnapshot:
    session_id: str
    revision: int
    message_count: int
    input_bytes: int
    pending_turn: bool


class ConversationSession:
    """One bounded conversation with one in-flight turn at a time.

    History is in memory only. Limits fail closed; history is never silently
    truncated, and a pending user message is not committed before a validated
    assistant response is supplied by Core.
    """

    def __init__(
        self,
        session_id: str,
        *,
        max_messages: int = 64,
        max_input_bytes: int = 32_768,
    ) -> None:
        if not isinstance(session_id, str) or not session_id or len(session_id) > 128:
            raise ValueError("INVALID_SESSION_ID")
        if type(max_messages) is not int or not 2 <= max_messages <= 256:
            raise ValueError("INVALID_SESSION_MESSAGE_LIMIT")
        if type(max_input_bytes) is not int or not 1 <= max_input_bytes <= 1_048_576:
            raise ValueError("INVALID_SESSION_BYTE_LIMIT")
        self._session_id = session_id
        self._max_messages = max_messages
        self._max_input_bytes = max_input_bytes
        self._history: list[UntrustedInferenceMessage] = []
        self._revision = 0
        self._pending: ConversationTurn | None = None
        self._lock = threading.RLock()

    @property
    def snapshot(self) -> ConversationSnapshot:
        with self._lock:
            return ConversationSnapshot(
                session_id=self._session_id,
                revision=self._revision,
                message_count=len(self._history),
                input_bytes=sum(len(item.content.encode("utf-8")) for item in self._history),
                pending_turn=self._pending is not None,
            )

    def begin_turn(self, user_content: str) -> ConversationTurn:
        if not isinstance(user_content, str) or not user_content.strip():
            raise ConversationSessionError("SESSION_USER_MESSAGE_INVALID")
        with self._lock:
            if self._pending is not None:
                raise ConversationSessionError("SESSION_TURN_ALREADY_PENDING")
            if len(self._history) + 2 > self._max_messages:
                raise ConversationSessionError("SESSION_MESSAGE_LIMIT_REACHED")
            current_bytes = sum(len(item.content.encode("utf-8")) for item in self._history)
            user_bytes = len(user_content.encode("utf-8"))
            if current_bytes + user_bytes > self._max_input_bytes:
                raise ConversationSessionError("SESSION_INPUT_LIMIT_REACHED")
            turn_id = f"{self._session_id}:{self._revision + 1}:{secrets.token_urlsafe(24)}"
            messages = tuple(self._history) + (
                UntrustedInferenceMessage("user", user_content),
            )
            turn = ConversationTurn(turn_id, self._revision, messages)
            self._pending = turn
            return turn

    def commit_turn(self, turn_id: str, assistant_content: str) -> ConversationSnapshot:
        if not isinstance(assistant_content, str) or not assistant_content.strip():
            raise ConversationSessionError("SESSION_ASSISTANT_MESSAGE_INVALID")
        with self._lock:
            pending = self._pending
            if pending is None or pending.turn_id != turn_id:
                raise ConversationSessionError("SESSION_TURN_TOKEN_INVALID")
            user_message = pending.messages[-1]
            added_bytes = (
                len(user_message.content.encode("utf-8"))
                + len(assistant_content.encode("utf-8"))
            )
            current_bytes = sum(len(item.content.encode("utf-8")) for item in self._history)
            if current_bytes + added_bytes > self._max_input_bytes:
                raise ConversationSessionError("SESSION_INPUT_LIMIT_REACHED")
            self._history.extend((
                user_message,
                UntrustedInferenceMessage("assistant_history", assistant_content),
            ))
            self._revision += 1
            self._pending = None
            return self.snapshot

    def abort_turn(self, turn_id: str) -> ConversationSnapshot:
        with self._lock:
            if self._pending is None or self._pending.turn_id != turn_id:
                raise ConversationSessionError("SESSION_TURN_TOKEN_INVALID")
            self._pending = None
            return self.snapshot

    def history_messages(self) -> tuple[UntrustedInferenceMessage, ...]:
        with self._lock:
            return tuple(self._history)

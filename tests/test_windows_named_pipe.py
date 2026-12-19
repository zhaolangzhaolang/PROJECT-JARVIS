"""Contract tests for restrictive named-pipe transport and strict JSON parsing."""
import os
import re
import sys
import unittest

from jarvis_core.owner_enrollment import OwnerEnrollmentError
from jarvis_core.windows_named_pipe import (
    PIPE_NAME, WindowsNamedPipeServer, parse_ipc_json_message, _WindowsPipeApi,
)


class FakePipeApi:
    def __init__(self, client_pid=4242, message=b'{"ok":true}'):
        self.client_pid_value = client_pid
        self.message = message
        self.created_name = None
        self.connected = False
        self.disconnected = False
        self.closed = False
        self.written = None

    def create_server(self, name):
        self.created_name = name
        return 77

    def connect(self, handle):
        self.connected = True

    def client_pid(self, handle):
        return self.client_pid_value

    def read_message(self, handle, maximum):
        self.asserted_maximum = maximum
        if len(self.message) > maximum:
            raise OwnerEnrollmentError(
                "OWNER_IPC_MESSAGE_TOO_LARGE", "fake oversized message"
            )
        return self.message

    def write_message(self, handle, payload):
        self.written = payload

    def disconnect(self, handle):
        self.disconnected = True

    def close(self, handle):
        self.closed = True


class WindowsNamedPipeTransportTests(unittest.TestCase):
    def test_server_uses_fixed_pipe_and_pins_client_pid(self):
        api = FakePipeApi(client_pid=4242)
        server = WindowsNamedPipeServer(expected_client_pid=4242, api=api)
        self.assertEqual(api.created_name, PIPE_NAME)
        server.accept()
        self.assertEqual(server.read_message(), b'{"ok":true}')
        server.write_message(b'{"accepted":true}')
        self.assertEqual(api.written, b'{"accepted":true}')
        server.close()
        self.assertTrue(api.disconnected)
        self.assertTrue(api.closed)

    def test_unexpected_client_pid_is_disconnected_and_rejected(self):
        api = FakePipeApi(client_pid=9999)
        server = WindowsNamedPipeServer(expected_client_pid=4242, api=api)
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_IPC_CLIENT_NOT_TRUSTED"):
            server.accept()
        self.assertTrue(api.disconnected)
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_IPC_NOT_CONNECTED"):
            server.read_message()
        server.close()

    def test_invalid_expected_pid_and_pipe_name_are_rejected(self):
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_IPC_EXPECTED_PID_INVALID"):
            WindowsNamedPipeServer(expected_client_pid=0, api=FakePipeApi())
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_IPC_PIPE_NAME_INVALID"):
            WindowsNamedPipeServer(
                expected_client_pid=4242, api=FakePipeApi(), name=r"\\.\pipe\other"
            )

    def test_second_accept_and_invalid_messages_are_rejected(self):
        api = FakePipeApi()
        server = WindowsNamedPipeServer(expected_client_pid=4242, api=api)
        server.accept()
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_IPC_ALREADY_CONNECTED"):
            server.accept()
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_IPC_MESSAGE_INVALID"):
            server.write_message(b"")
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_IPC_MESSAGE_INVALID"):
            server.write_message(b"x" * (64 * 1024 + 1))
        server.close()

    def test_protocol_read_failure_disconnects_client(self):
        api = FakePipeApi(message=b"x" * (64 * 1024 + 1))
        server = WindowsNamedPipeServer(expected_client_pid=4242, api=api)
        server.accept()
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_IPC_MESSAGE_TOO_LARGE"):
            server.read_message()
        self.assertTrue(api.disconnected)
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_IPC_NOT_CONNECTED"):
            server.read_message()
        server.close()

    def test_strict_json_parser_accepts_object(self):
        self.assertEqual(parse_ipc_json_message(b'{"version":1,"payload":{}}'),
                         {"version": 1, "payload": {}})

    def test_strict_json_parser_rejects_duplicate_keys_and_non_finite_values(self):
        for payload in (
            b'{"operation":"safe","operation":"unsafe"}',
            b'{"value":NaN}',
            b'{"value":Infinity}',
            b'{"value":-Infinity}',
        ):
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_IPC_JSON_INVALID"):
                    parse_ipc_json_message(payload)

    def test_strict_json_parser_rejects_non_utf8_non_object_and_oversize(self):
        for payload in (b'\xff', b'[]', b'null', b'x' * (64 * 1024 + 1)):
            with self.subTest(payload=payload[:10]):
                with self.assertRaises(OwnerEnrollmentError):
                    parse_ipc_json_message(payload)



@unittest.skipUnless(sys.platform == "win32", "native named-pipe integration only")
class WindowsNamedPipeNativeIntegrationTests(unittest.TestCase):
    def test_current_token_has_a_valid_logon_session_sid(self):
        sid = _WindowsPipeApi()._current_logon_sid()
        self.assertRegex(sid, r"^S-1-5-5-[0-9]+-[0-9]+$")

    def test_real_pipe_creation_acl_and_first_instance_exclusion(self):
        server = WindowsNamedPipeServer(expected_client_pid=os.getpid())
        try:
            self.assertIsNotNone(server._handle)
            with self.assertRaises(OwnerEnrollmentError):
                WindowsNamedPipeServer(expected_client_pid=os.getpid())
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()

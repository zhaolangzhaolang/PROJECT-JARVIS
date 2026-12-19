"""Windows-only integration tests for the experimental NtCreateFile relative probe."""
import os
import tempfile
import unittest
from pathlib import Path

from jarvis_core.windows_native_probe import open_existing_no_redirect
from jarvis_core.windows_nt_relative_probe import (
    STATUS_REPARSE_POINT_ENCOUNTERED,
    NtStatusError,
    open_directory_component_no_reparse,
    inspect_directory_handle,
    probe_ntcreatefile_relative,
)


class NtCreateFileRelativeProbeTests(unittest.TestCase):
    def test_probe_does_not_claim_support_off_windows(self):
        if os.name != "nt":
            self.assertFalse(probe_ntcreatefile_relative())

    @unittest.skipUnless(os.name == "nt", "Windows-only NtCreateFile integration test")
    def test_opens_child_directory_relative_to_parent_handle(self):
        if not probe_ntcreatefile_relative():
            self.skipTest("CreateFile3 prerequisite unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "child").mkdir()
            (root / "child" / "grandchild").mkdir()
            with open_existing_no_redirect(str(root), directory=True) as root_handle:
                with open_directory_component_no_reparse(root_handle, "child") as child_handle:
                    self.assertGreater(child_handle.value, 0)
                    root_identity = inspect_directory_handle(root_handle)
                    child_identity = inspect_directory_handle(child_handle)
                    self.assertTrue(root_identity.is_directory)
                    self.assertTrue(child_identity.is_directory)
                    self.assertEqual(root_identity.volume_serial, child_identity.volume_serial)
                    self.assertNotEqual(root_identity.file_id, child_identity.file_id)
                    self.assertEqual(child_identity.reparse_tag, 0)
                    with open_directory_component_no_reparse(child_handle, "grandchild") as grandchild_handle:
                        self.assertGreater(grandchild_handle.value, 0)
                        grandchild_identity = inspect_directory_handle(grandchild_handle)
                        self.assertEqual(child_identity.volume_serial, grandchild_identity.volume_serial)

    @unittest.skipUnless(os.name == "nt", "Windows-only NtCreateFile integration test")
    def test_rejects_final_directory_symlink_component(self):
        if not probe_ntcreatefile_relative():
            self.skipTest("CreateFile3 prerequisite unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "outside").mkdir()
            try:
                (root / "link").symlink_to(root / "outside", target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"Directory symlink creation unavailable: {exc}")
            with open_existing_no_redirect(str(root), directory=True) as root_handle:
                with self.assertRaises(NtStatusError) as raised:
                    open_directory_component_no_reparse(root_handle, "link")
                self.assertEqual(raised.exception.ntstatus, STATUS_REPARSE_POINT_ENCOUNTERED)

    @unittest.skipUnless(os.name == "nt", "Windows-only NtCreateFile integration test")
    def test_rejects_intermediate_directory_symlink_component(self):
        if not probe_ntcreatefile_relative():
            self.skipTest("CreateFile3 prerequisite unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "outside").mkdir()
            try:
                (root / "junction").symlink_to(root / "outside", target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"Directory symlink/junction creation unavailable: {exc}")
            with open_existing_no_redirect(str(root), directory=True) as root_handle:
                with self.assertRaises(NtStatusError) as raised:
                    open_directory_component_no_reparse(root_handle, "junction")
                self.assertEqual(raised.exception.ntstatus, STATUS_REPARSE_POINT_ENCOUNTERED)


if __name__ == "__main__":
    unittest.main()

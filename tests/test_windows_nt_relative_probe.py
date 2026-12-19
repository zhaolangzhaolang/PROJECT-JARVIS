"""Windows-only integration tests for the experimental NtCreateFile relative probe."""
import os
import ctypes
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from jarvis_core.windows_native_probe import open_existing_no_redirect, WindowsNativeError, ERROR_REPARSE_POINT_ENCOUNTERED, CreateFile3Handle
from jarvis_core.windows_nt_relative_probe import (
    STATUS_REPARSE_POINT_ENCOUNTERED,
    NtStatusError,
    open_directory_component_no_reparse,
    inspect_directory_handle,
    open_file_component_no_reparse,
    inspect_file_handle,
    read_file_handle,
    probe_ntcreatefile_relative,
    inspect_volume,
    VolumeIdentity,
    validate_supported_volume,
    FILE_SUPPORTS_REPARSE_POINTS,
    STATUS_NOT_SUPPORTED,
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
                    root_volume = inspect_volume(root_handle)
                    child_volume = inspect_volume(child_handle)
                    self.assertEqual(root_volume.filesystem_name.upper(), "NTFS")
                    self.assertEqual(root_volume.volume_serial_32, child_volume.volume_serial_32)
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


    @unittest.skipUnless(os.name == "nt", "Windows-only NtCreateFile file test")
    def test_opens_inspects_and_reads_regular_file_by_parent_handle(self):
        if not probe_ntcreatefile_relative():
            self.skipTest("CreateFile3 prerequisite unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            expected = b"JARVIS read-only probe"
            (root / "sample.txt").write_bytes(expected)
            with open_existing_no_redirect(str(root), directory=True) as root_handle:
                with open_file_component_no_reparse(root_handle, "sample.txt") as file_handle:
                    identity = inspect_file_handle(file_handle)
                    self.assertFalse(identity.is_directory)
                    self.assertEqual(identity.link_count, 1)
                    self.assertEqual(identity.reparse_tag, 0)
                    self.assertEqual(read_file_handle(file_handle, max_bytes=1024), expected)
                    with self.assertRaises(ValueError):
                        read_file_handle(file_handle, max_bytes=2)

    @unittest.skipUnless(os.name == "nt", "Windows-only NtCreateFile file test")
    def test_rejects_file_symlink_component(self):
        if not probe_ntcreatefile_relative():
            self.skipTest("CreateFile3 prerequisite unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "target.txt").write_text("not to be followed", encoding="utf-8")
            try:
                (root / "link.txt").symlink_to(root / "target.txt")
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"File symlink creation unavailable: {exc}")
            with open_existing_no_redirect(str(root), directory=True) as root_handle:
                with self.assertRaises(NtStatusError) as raised:
                    open_file_component_no_reparse(root_handle, "link.txt")
                self.assertEqual(raised.exception.ntstatus, STATUS_REPARSE_POINT_ENCOUNTERED)

    @unittest.skipUnless(os.name == "nt", "Windows-only hardlink test")
    def test_rejects_hard_linked_file(self):
        if not probe_ntcreatefile_relative():
            self.skipTest("CreateFile3 prerequisite unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "original.txt").write_text("same file identity", encoding="utf-8")
            try:
                os.link(root / "original.txt", root / "second-name.txt")
            except OSError as exc:
                self.skipTest(f"Hard link creation unavailable: {exc}")
            with open_existing_no_redirect(str(root), directory=True) as root_handle:
                with open_file_component_no_reparse(root_handle, "original.txt") as file_handle:
                    with self.assertRaises(NtStatusError):
                        inspect_file_handle(file_handle)

    @unittest.skipUnless(os.name == "nt", "Windows-only root admission test")
    def test_root_directory_symlink_is_rejected(self):
        if not probe_ntcreatefile_relative():
            self.skipTest("CreateFile3 prerequisite unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "real").mkdir()
            try:
                (root / "root-link").symlink_to(root / "real", target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"Directory symlink creation unavailable: {exc}")
            with self.assertRaises(WindowsNativeError) as raised:
                open_existing_no_redirect(str(root / "root-link"), directory=True)
            self.assertEqual(raised.exception.winerror, ERROR_REPARSE_POINT_ENCOUNTERED)

    @unittest.skipUnless(os.name == "nt", "Windows-only TOCTOU sharing test")
    def test_retained_root_handle_blocks_root_rename(self):
        if not probe_ntcreatefile_relative():
            self.skipTest("CreateFile3 prerequisite unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "authorized"
            moved = Path(temp) / "moved"
            root.mkdir()
            with open_existing_no_redirect(str(root), directory=True):
                with self.assertRaises(OSError):
                    root.rename(moved)
            self.assertTrue(root.is_dir())
            self.assertFalse(moved.exists())

    @unittest.skipUnless(os.name == "nt", "Windows-only TOCTOU sharing test")
    def test_retained_child_handle_blocks_child_rename(self):
        if not probe_ntcreatefile_relative():
            self.skipTest("CreateFile3 prerequisite unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "child").mkdir()
            moved = root / "moved"
            with open_existing_no_redirect(str(root), directory=True) as root_handle:
                with open_directory_component_no_reparse(root_handle, "child"):
                    with self.assertRaises(OSError):
                        (root / "child").rename(moved)
            self.assertTrue((root / "child").is_dir())
            self.assertFalse(moved.exists())

    @unittest.skipUnless(os.name == "nt", "Windows-only concurrent replacement stress test")
    def test_concurrent_child_replacement_never_changes_handle_relative_read(self):
        if not probe_ntcreatefile_relative():
            self.skipTest("CreateFile3 prerequisite unavailable")
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "authorized"
            outside = base / "outside"
            root.mkdir()
            outside.mkdir()
            (root / "child").mkdir()
            (root / "child" / "data.txt").write_bytes(b"AUTHORIZED")
            (outside / "data.txt").write_bytes(b"OUTSIDE")
            moved = root / "moved-child"
            attacker_attempts = 0
            start = threading.Event()

            def attacker():
                nonlocal attacker_attempts
                start.wait()
                for _ in range(100):
                    attacker_attempts += 1
                    try:
                        (root / "child").rename(moved)
                    except OSError:
                        continue
                    try:
                        (root / "child").symlink_to(outside, target_is_directory=True)
                    except OSError:
                        pass
                    try:
                        (root / "child").rmdir()
                    except OSError:
                        pass
                    try:
                        moved.rename(root / "child")
                    except OSError:
                        pass

            with open_existing_no_redirect(str(root), directory=True) as root_handle:
                # Prove the authorized path works before introducing concurrent namespace churn.
                with open_directory_component_no_reparse(root_handle, "child") as child_handle:
                    with open_file_component_no_reparse(child_handle, "data.txt") as file_handle:
                        self.assertEqual(read_file_handle(file_handle, max_bytes=128), b"AUTHORIZED")
                worker = threading.Thread(target=attacker, daemon=True)
                worker.start()
                start.set()
                successful_reads = 1
                allowed_denials = {0xC0000043, 0xC000050B, 0xC0000034, 0xC000003A}
                for _ in range(50):
                    try:
                        with open_directory_component_no_reparse(root_handle, "child") as child_handle:
                            with open_file_component_no_reparse(child_handle, "data.txt") as file_handle:
                                data = read_file_handle(file_handle, max_bytes=128)
                                self.assertEqual(data, b"AUTHORIZED")
                                successful_reads += 1
                    except NtStatusError as error:
                        if error.ntstatus not in allowed_denials:
                            raise
                worker.join(timeout=5)
                self.assertFalse(worker.is_alive())
                child_path = root / "child"
                if child_path.is_symlink():
                    child_path.rmdir()
                if moved.exists() and not child_path.exists():
                    moved.rename(child_path)
                self.assertTrue(child_path.is_dir())
                self.assertGreater(successful_reads, 0)
                self.assertEqual(attacker_attempts, 100)
                self.assertFalse(moved.exists())


    @unittest.skipUnless(os.name == "nt", "Windows-only NTFS junction test")
    def test_rejects_directory_junction_component(self):
        if not probe_ntcreatefile_relative():
            self.skipTest("CreateFile3 prerequisite unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            outside = root / "outside"
            outside.mkdir()
            junction = root / "junction"
            result = subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(junction), str(outside)], capture_output=True, text=True)
            if result.returncode != 0:
                self.skipTest(f"Junction creation unavailable: {result.stderr or result.stdout}")
            with open_existing_no_redirect(str(root), directory=True) as root_handle:
                with self.assertRaises(NtStatusError) as raised:
                    open_directory_component_no_reparse(root_handle, "junction")
                self.assertEqual(raised.exception.ntstatus, STATUS_REPARSE_POINT_ENCOUNTERED)


    def test_volume_gate_accepts_ntfs_and_rejects_other_filesystems(self):
        valid = VolumeIdentity("test-volume", "NTFS", 1234, 255, FILE_SUPPORTS_REPARSE_POINTS)
        self.assertEqual(validate_supported_volume(valid), valid)
        unsupported = VolumeIdentity("test-volume", "ReFS", 1234, 255, FILE_SUPPORTS_REPARSE_POINTS)
        with self.assertRaises(NtStatusError) as raised:
            validate_supported_volume(unsupported)
        self.assertEqual(raised.exception.ntstatus, STATUS_NOT_SUPPORTED)
        no_reparse = VolumeIdentity("test-volume", "NTFS", 1234, 255, 0)
        with self.assertRaises(NtStatusError):
            validate_supported_volume(no_reparse)


    @unittest.skipUnless(os.name == "nt", "Windows-only pre-existing DELETE handle test")
    def test_preexisting_delete_handle_causes_relative_open_to_fail_closed(self):
        if not probe_ntcreatefile_relative():
            self.skipTest("CreateFile3 prerequisite unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            child = root / "child"
            child.mkdir()
            with open_existing_no_redirect(str(root), directory=True) as root_handle:
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                create_file = kernel32.CreateFileW
                create_file.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
                create_file.restype = ctypes.c_void_p
                raw = create_file(str(child), 0x00010000, 0x00000007, None, 3, 0x02000000, None)
                if raw == ctypes.c_void_p(-1).value or raw is None:
                    self.skipTest(f"Could not obtain pre-existing DELETE handle: {ctypes.get_last_error()}")
                with CreateFile3Handle(int(raw)):
                    with self.assertRaises(NtStatusError) as raised:
                        open_directory_component_no_reparse(root_handle, "child")
                    self.assertEqual(raised.exception.ntstatus, 0xC0000043)
                with open_directory_component_no_reparse(root_handle, "child") as child_handle:
                    self.assertGreater(child_handle.value, 0)

if __name__ == "__main__":
    unittest.main()


class CaseSensitivityGateTests(unittest.TestCase):
    def test_accepts_default_case_insensitive_directory(self):
        from jarvis_core.windows_nt_relative_probe import validate_case_sensitive_directory_flags
        self.assertIsNone(validate_case_sensitive_directory_flags(0))

    def test_rejects_case_sensitive_directory(self):
        from jarvis_core.windows_nt_relative_probe import (
            FILE_CS_FLAG_CASE_SENSITIVE_DIR,
            validate_case_sensitive_directory_flags,
        )
        with self.assertRaises(NtStatusError) as raised:
            validate_case_sensitive_directory_flags(FILE_CS_FLAG_CASE_SENSITIVE_DIR)
        self.assertEqual(raised.exception.ntstatus, STATUS_NOT_SUPPORTED)

    def test_rejects_unknown_case_sensitivity_flags(self):
        from jarvis_core.windows_nt_relative_probe import validate_case_sensitive_directory_flags
        with self.assertRaises(NtStatusError):
            validate_case_sensitive_directory_flags(0x80000000)

    def test_rejects_invalid_case_sensitivity_flags(self):
        from jarvis_core.windows_nt_relative_probe import validate_case_sensitive_directory_flags
        for value in (-1, True, "0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_case_sensitive_directory_flags(value)


class ReparseTagGateTests(unittest.TestCase):
    def test_accepts_plain_directory_metadata(self):
        from jarvis_core.windows_nt_relative_probe import validate_no_reparse_tag
        self.assertIsNone(validate_no_reparse_tag(0x10, 0))

    def test_rejects_volume_mount_point_tag(self):
        from jarvis_core.windows_nt_relative_probe import (
            FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_MOUNT_POINT,
            validate_no_reparse_tag,
        )
        with self.assertRaises(NtStatusError) as raised:
            validate_no_reparse_tag(FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_MOUNT_POINT)
        self.assertEqual(raised.exception.ntstatus, STATUS_REPARSE_POINT_ENCOUNTERED)

    def test_rejects_unknown_reparse_tag_even_when_tag_is_not_recognized(self):
        from jarvis_core.windows_nt_relative_probe import FILE_ATTRIBUTE_REPARSE_POINT, validate_no_reparse_tag
        with self.assertRaises(NtStatusError):
            validate_no_reparse_tag(FILE_ATTRIBUTE_REPARSE_POINT, 0xE1234567)

    def test_rejects_reparse_attribute_without_tag(self):
        from jarvis_core.windows_nt_relative_probe import FILE_ATTRIBUTE_REPARSE_POINT, validate_no_reparse_tag
        with self.assertRaises(NtStatusError):
            validate_no_reparse_tag(FILE_ATTRIBUTE_REPARSE_POINT, 0)

    def test_rejects_tag_without_reparse_attribute(self):
        from jarvis_core.windows_nt_relative_probe import validate_no_reparse_tag
        with self.assertRaises(NtStatusError):
            validate_no_reparse_tag(0, 0xE1234567)

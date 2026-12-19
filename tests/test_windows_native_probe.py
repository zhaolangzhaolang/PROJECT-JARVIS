"""Platform-aware tests for the experimental CreateFile3 primitive."""
import os
import tempfile
import unittest
from pathlib import Path

from jarvis_core.windows_native_probe import (
    ERROR_REPARSE_POINT_ENCOUNTERED,
    probe_createfile3,
    open_existing_no_redirect,
    WindowsNativeError,
)


class WindowsNativeProbeTests(unittest.TestCase):
    def test_probe_never_claims_complete_backend(self):
        result = probe_createfile3()
        self.assertFalse(result.supports_root_relative_open)
        self.assertFalse(result.complete_secure_backend)
        if os.name != "nt":
            self.assertFalse(result.redirect_block_flag_eligible)

    @unittest.skipUnless(os.name == "nt", "Windows-only CreateFile3 integration test")
    def test_regular_file_opens_without_redirects_when_supported(self):
        probe = probe_createfile3()
        if not probe.redirect_block_flag_eligible:
            self.skipTest("CreateFile3 redirect-block flag requires Windows 11 24H2+")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "plain.txt"
            path.write_text("safe test data", encoding="utf-8")
            with open_existing_no_redirect(str(path)) as handle:
                self.assertGreater(handle.value, 0)

    @unittest.skipUnless(os.name == "nt", "Windows-only CreateFile3 integration test")
    def test_final_symlink_is_not_followed_when_supported(self):
        probe = probe_createfile3()
        if not probe.redirect_block_flag_eligible:
            self.skipTest("CreateFile3 redirect-block flag requires Windows 11 24H2+")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "target.txt"
            link = root / "link.txt"
            target.write_text("must not be reached", encoding="utf-8")
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"Symlink creation unavailable: {exc}")
            with self.assertRaises(WindowsNativeError) as raised:
                open_existing_no_redirect(str(link))
            self.assertEqual(raised.exception.winerror, ERROR_REPARSE_POINT_ENCOUNTERED)

    @unittest.skipUnless(os.name == "nt", "Windows-only CreateFile3 integration test")
    def test_intermediate_symlink_is_not_followed_when_supported(self):
        probe = probe_createfile3()
        if not probe.redirect_block_flag_eligible:
            self.skipTest("CreateFile3 redirect-block flag requires Windows 11 24H2+")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            outside = root / "outside"
            outside.mkdir()
            (outside / "secret.txt").write_text("must not be reached", encoding="utf-8")
            link_dir = root / "linked"
            try:
                link_dir.symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"Directory symlink creation unavailable: {exc}")
            with self.assertRaises(WindowsNativeError) as raised:
                open_existing_no_redirect(str(link_dir / "secret.txt"))
            self.assertEqual(raised.exception.winerror, ERROR_REPARSE_POINT_ENCOUNTERED)


if __name__ == "__main__":
    unittest.main()

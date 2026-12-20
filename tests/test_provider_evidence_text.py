import hashlib
import unittest
from dataclasses import FrozenInstanceError

from jarvis_core.provider_evidence_text import (
    MAX_PROVIDER_EVIDENCE_TEXT_BYTES,
    ProviderEvidenceTextError,
    build_provider_evidence_text_view,
)


class ProviderEvidenceTextTests(unittest.TestCase):
    def test_utf8_text_is_preserved_exactly_including_line_endings_and_bom(self):
        source = b"\xef\xbb\xbfHeader\r\nSecond line\t\xe4\xb8\xad\xe6\x96\x87"
        view = build_provider_evidence_text_view(source, media_type="text/plain")
        self.assertEqual(view.text.encode("utf-8"), source)
        self.assertEqual(view.source_sha256, hashlib.sha256(source).hexdigest())
        self.assertEqual(view.extracted_text_sha256, hashlib.sha256(source).hexdigest())
        self.assertEqual(view.line_count, 2)
        self.assertEqual(view.encoding, "utf-8")

    def test_html_pdf_and_other_types_are_not_parsed(self):
        for media_type in ("text/html", "application/pdf", "application/json", "text/markdown"):
            with self.subTest(media_type=media_type), self.assertRaisesRegex(
                ProviderEvidenceTextError, "SOURCE_TEXT_MEDIA_TYPE_UNSUPPORTED"
            ):
                build_provider_evidence_text_view(b"content", media_type=media_type)

    def test_invalid_utf8_and_nul_are_rejected(self):
        for source, expected in (
            (b"\xff", "SOURCE_TEXT_UTF8_INVALID"),
            (b"before\x00after", "SOURCE_TEXT_NUL_FORBIDDEN"),
        ):
            with self.subTest(expected=expected), self.assertRaisesRegex(
                ProviderEvidenceTextError, expected
            ):
                build_provider_evidence_text_view(source, media_type="text/plain")

    def test_bidi_and_other_controls_are_flagged_not_silently_removed(self):
        source = "safe\u202eevil\x01\n".encode("utf-8")
        view = build_provider_evidence_text_view(source, media_type="text/plain")
        self.assertEqual(view.text.encode("utf-8"), source)
        self.assertTrue(view.contains_bidi_controls)
        self.assertTrue(view.contains_nonprinting_controls)

    def test_empty_oversized_mutable_and_invalid_limit_fail(self):
        cases = (
            (b"", 10, "SOURCE_TEXT_SIZE_INVALID"),
            (b"x" * 11, 10, "SOURCE_TEXT_SIZE_INVALID"),
            (bytearray(b"x"), 10, "SOURCE_ARTIFACT_BYTES_REQUIRED"),
            (b"x", MAX_PROVIDER_EVIDENCE_TEXT_BYTES + 1, "SOURCE_TEXT_LIMIT_INVALID"),
        )
        for source, limit, expected in cases:
            with self.subTest(expected=expected), self.assertRaisesRegex(
                ProviderEvidenceTextError, expected
            ):
                build_provider_evidence_text_view(
                    source, media_type="text/plain", max_bytes=limit
                )

    def test_result_is_immutable(self):
        view = build_provider_evidence_text_view(b"text", media_type="text/plain")
        with self.assertRaises((FrozenInstanceError, AttributeError)):
            view.text = "changed"


if __name__ == "__main__":
    unittest.main()

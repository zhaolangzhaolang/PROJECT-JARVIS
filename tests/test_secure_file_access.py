"""Tests for the fail-closed secure file backend contract."""
import unittest

from jarvis_core.secure_file_access import (
    HandleIdentity,
    OpenedFileEvidence,
    SecureBackendCapabilities,
    validate_backend_capabilities,
    validate_opened_file,
    validate_root_identity,
)
from jarvis_core.validation import CoreValidationError


def capabilities(**overrides):
    values = dict(
        platform="windows",
        backend_version="test-native-0",
        supports_root_relative_open=True,
        blocks_reparse_traversal_for_all_components=True,
        supports_reparse_tag_inspection=True,
        supports_stable_file_id=True,
        supports_stable_volume_id=True,
        supports_case_sensitivity_probe=True,
        supports_atomic_open_beneath=True,
        supports_read_only_handles=True,
        supports_network_path_detection=True,
        supports_link_count_inspection=True,
    )
    values.update(overrides)
    return SecureBackendCapabilities(**values)


def root_identity(**overrides):
    values = dict(
        volume_id="volume-1",
        file_id="root-id",
        is_directory=True,
        is_reparse_point=False,
        is_network_resource=False,
        is_case_sensitive_directory=False,
        link_count=None,
        final_path="\\\\?\\Volume{one}\\Workspace",
    )
    values.update(overrides)
    return HandleIdentity(**values)


def file_evidence(**overrides):
    identity_values = dict(
        volume_id="volume-1",
        file_id="file-id",
        is_directory=False,
        is_reparse_point=False,
        is_network_resource=False,
        is_case_sensitive_directory=False,
        link_count=1,
        final_path="\\\\?\\Volume{one}\\Workspace\\report.txt",
    )
    evidence_values = dict(
        ancestor_file_ids=("root-id",),
        opened_relative_to_root_handle=True,
        reparse_traversal_blocked=True,
        access_mode="read",
    )
    identity_overrides = overrides.pop("identity", {})
    identity_values.update(identity_overrides)
    evidence_values.update(overrides)
    return OpenedFileEvidence(
        identity=HandleIdentity(**identity_values), **evidence_values
    )


class SecureFileAccessContractTests(unittest.TestCase):
    def test_complete_backend_capabilities_are_accepted(self):
        validate_backend_capabilities(capabilities())

    def test_missing_native_security_capability_fails_closed(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_BACKEND_UNSUPPORTED"):
            validate_backend_capabilities(
                capabilities(blocks_reparse_traversal_for_all_components=False)
            )

    def test_non_windows_backend_is_rejected(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_BACKEND_UNSUPPORTED"):
            validate_backend_capabilities(capabilities(platform="linux"))

    def test_root_must_be_a_real_directory(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_ROOT_NOT_DIRECTORY"):
            validate_root_identity(root_identity(is_directory=False))

    def test_root_reparse_point_is_rejected(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_ROOT_REPARSE_POINT"):
            validate_root_identity(root_identity(is_reparse_point=True))

    def test_network_root_is_rejected(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_ROOT_NETWORK_UNSUPPORTED"):
            validate_root_identity(root_identity(is_network_resource=True))

    def test_case_sensitive_root_is_rejected(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_ROOT_CASE_MODE_UNSUPPORTED"):
            validate_root_identity(root_identity(is_case_sensitive_directory=True))

    def test_valid_read_only_file_evidence_is_accepted(self):
        validate_root_identity(root_identity())
        validate_opened_file(root_identity(), file_evidence())

    def test_target_must_be_opened_relative_to_root_handle(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_OPEN_NOT_ROOT_RELATIVE"):
            validate_opened_file(
                root_identity(),
                file_evidence(opened_relative_to_root_handle=False),
            )

    def test_unblocked_reparse_traversal_is_rejected(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_REPARSE_TRAVERSAL"):
            validate_opened_file(
                root_identity(),
                file_evidence(reparse_traversal_blocked=False),
            )

    def test_cross_volume_target_is_rejected(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_CROSS_VOLUME_DENIED"):
            validate_opened_file(
                root_identity(),
                file_evidence(identity={"volume_id": "volume-2"}),
            )

    def test_target_ancestry_must_include_root_file_id(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_TARGET_OUTSIDE_ROOT"):
            validate_opened_file(
                root_identity(),
                file_evidence(ancestor_file_ids=("other-root",)),
            )

    def test_write_access_is_not_supported(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_ACCESS_MODE_DENIED"):
            validate_opened_file(
                root_identity(),
                file_evidence(access_mode="write"),
            )

    def test_hard_linked_target_is_rejected(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_HARDLINK_UNSUPPORTED"):
            validate_opened_file(
                root_identity(),
                file_evidence(identity={"link_count": 2}),
            )

    def test_unknown_link_count_is_rejected(self):
        with self.assertRaisesRegex(CoreValidationError, "SECURE_HARDLINK_UNSUPPORTED"):
            validate_opened_file(
                root_identity(),
                file_evidence(identity={"link_count": None}),
            )


if __name__ == "__main__":
    unittest.main()

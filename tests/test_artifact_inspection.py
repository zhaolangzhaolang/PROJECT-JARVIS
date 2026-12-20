"""Adversarial tests for read-only .jskill archive inspection."""
import io
import json
import stat
import unittest
from datetime import datetime, timezone
import zipfile
import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jarvis_core.artifact_inspection import (
    ArchiveLimits, ArtifactInspectionError, inspect_skill_archive,
    verify_and_inspect_skill_archive,
)
from jarvis_core.provenance import canonical_json, sha256_digest, signed_statement_bytes


NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)


MANIFEST = {
    "manifest_version":"0.1",
    "skill_id":"example.read",
    "skill_version":"1.0.0",
    "provider":"JARVIS test fixture",
    "description":"Read-only test skill",
    "entrypoint":{"transport":"stdio","protocol_version":"0.1"},
    "input_schema":{"type":"object"},
    "output_schema_ref":"payload/output.schema.json",
    "permissions":[],
    "behavior":{
        "read_only":True,"has_side_effects":False,"reversible":True,
        "supports_cancel":True,"idempotent":True,
        "max_timeout_seconds":10,"max_concurrency":1,
    },
    "data_handling":{"network_access":False,"sends_data_to_external_services":False},
    "verification_methods":["result_schema_valid"],
    "publisher":{"kind":"third_party","identity":"publisher.example"},
}


def make_zip(entries, *, compression=zipfile.ZIP_DEFLATED):
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w",compression=compression) as archive:
        for item in entries:
            if isinstance(item, tuple) and len(item) == 3:
                name,data,mode=item
                info=zipfile.ZipInfo(name)
                info.compress_type=compression
                info.external_attr=(mode & 0xFFFF) << 16
                archive.writestr(info,data)
            else:
                name,data=item
                archive.writestr(name,data)
    return stream.getvalue()


def expected_manifest_digest(manifest=MANIFEST):
    return sha256_digest(canonical_json(manifest).encode("utf-8"))


class ArtifactInspectionTests(unittest.TestCase):
    def inspect(self, package, *, manifest_digest=None, limits=None):
        return inspect_skill_archive(
            package,
            expected_artifact_digest=sha256_digest(package),
            expected_manifest_digest=manifest_digest or expected_manifest_digest(),
            limits=limits,
        )

    def valid_package(self):
        return make_zip([
            ("manifest.json",json.dumps(MANIFEST,separators=(",",":")).encode()),
            ("payload/",""),
            ("payload/entry.py",b"# never executed"),
            ("payload/output.schema.json",b'{"type":"object"}'),
        ])

    def signed_release(self, package, *, skill_id="example.read"):
        private_key=Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        public_key=private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
        fingerprint=sha256_digest(public_key)
        trust_root={
            "schema_version":"0.1","key_id":"test-key","publisher_id":"publisher.example",
            "algorithm":"ed25519","public_key_b64":base64.b64encode(public_key).decode("ascii"),
            "key_fingerprint":fingerprint,"valid_from":"2026-12-19T00:00:00Z",
            "valid_until":None,"status":"trusted",
        }
        statement={
            "statement_version":"0.1","skill_id":skill_id,"skill_version":"1.0.0",
            "release_id":"release-test","manifest_digest":expected_manifest_digest(),
            "artifact_digest":sha256_digest(package),"publisher_id":"publisher.example",
            "key_fingerprint":fingerprint,"source_uri":None,"source_commit":None,
            "dependency_lock_digest":None,"build_attestation_digest":None,
        }
        signature=base64.b64encode(private_key.sign(signed_statement_bytes(statement))).decode("ascii")
        return trust_root,statement,signature

    def test_signed_release_verifies_then_binds_manifest_identity(self):
        package=self.valid_package()
        root,statement,signature=self.signed_release(package)
        result=verify_and_inspect_skill_archive(
            package,trust_root=root,signed_statement=statement,signature_b64=signature,now=NOW)
        self.assertEqual(result.manifest["skill_id"],statement["skill_id"])

    def test_signed_statement_cannot_claim_another_skill_identity(self):
        package=self.valid_package()
        root,statement,signature=self.signed_release(package,skill_id="other.read")
        with self.assertRaisesRegex(ArtifactInspectionError,"PROVENANCE_SKILL_ID_MISMATCH"):
            verify_and_inspect_skill_archive(
                package,trust_root=root,signed_statement=statement,signature_b64=signature,now=NOW)

    def test_unicode_normalization_collision_is_rejected(self):
        package=make_zip([
            ("manifest.json",json.dumps(MANIFEST).encode()),
            ("payload/caf\u00e9.txt",b"a"),
            ("payload/cafe\u0301.txt",b"b"),
        ])
        with self.assertRaisesRegex(ArtifactInspectionError,"ARCHIVE_DUPLICATE_PATH"):
            self.inspect(package)

    def test_local_header_crc_mismatch_is_rejected(self):
        package=bytearray(self.valid_package())
        # Local header CRC-32 starts at byte offset 14.
        package[14:18]=bytes(4)
        package=bytes(package)
        with self.assertRaisesRegex(ArtifactInspectionError,"ARCHIVE_HEADER_MISMATCH"):
            self.inspect(package)

    def test_nested_zip_payload_is_rejected(self):
        nested=make_zip([("inside.txt",b"not extracted")])
        package=make_zip([
            ("manifest.json",json.dumps(MANIFEST).encode()),
            ("payload/nested.zip",nested),
        ],compression=zipfile.ZIP_STORED)
        with self.assertRaisesRegex(ArtifactInspectionError,"ARCHIVE_NESTED_ARCHIVE"):
            self.inspect(package)

    def test_payload_root_must_be_directory(self):
        package=make_zip([
            ("manifest.json",json.dumps(MANIFEST).encode()),
            ("payload",b"not a directory"),
        ])
        with self.assertRaisesRegex(ArtifactInspectionError,"ARCHIVE_LAYOUT_INVALID"):
            self.inspect(package)

    def test_valid_archive_is_inspected_without_extracting(self):
        package=self.valid_package()
        result=self.inspect(package)
        self.assertEqual(result.manifest["skill_id"],"example.read")
        self.assertEqual(result.file_count,3)
        self.assertGreater(result.expanded_bytes,0)

    def test_artifact_digest_mismatch_is_rejected(self):
        package=self.valid_package()
        with self.assertRaisesRegex(ArtifactInspectionError,"ARTIFACT_DIGEST_MISMATCH"):
            inspect_skill_archive(package,expected_artifact_digest="sha256:"+"0"*64,
                                  expected_manifest_digest=expected_manifest_digest())

    def test_path_traversal_is_rejected(self):
        package=make_zip([("manifest.json",json.dumps(MANIFEST).encode()),("../escape.txt",b"x")])
        with self.assertRaisesRegex(ArtifactInspectionError,"ARCHIVE_PATH_INVALID"):
            self.inspect(package)

    def test_absolute_and_windows_drive_paths_are_rejected(self):
        for name in ("/escape.txt","C:/escape.txt","payload/../escape.txt"):
            with self.subTest(name=name):
                package=make_zip([("manifest.json",json.dumps(MANIFEST).encode()),(name,b"x")])
                with self.assertRaises(ArtifactInspectionError):
                    self.inspect(package)
        # Patch raw ZIP bytes: zipfile's Windows writer normalizes backslashes.
        package=make_zip([("manifest.json",json.dumps(MANIFEST).encode()),("payload/escape.txt",b"x")])
        package=package.replace(b"payload/escape.txt",("payload"+chr(92)+"escape.txt").encode("ascii"))
        with self.assertRaisesRegex(ArtifactInspectionError,"ARCHIVE_PATH_INVALID"):
            self.inspect(package)

    def test_casefold_duplicate_paths_are_rejected(self):
        package=make_zip([
            ("manifest.json",json.dumps(MANIFEST).encode()),
            ("payload/Readme.txt",b"a"),("payload/README.txt",b"b"),
        ])
        with self.assertRaisesRegex(ArtifactInspectionError,"ARCHIVE_DUPLICATE_PATH"):
            self.inspect(package)

    def test_symlink_entry_is_rejected(self):
        package=make_zip([
            ("manifest.json",json.dumps(MANIFEST).encode()),
            ("payload/link",b"target",stat.S_IFLNK|0o777),
        ])
        with self.assertRaisesRegex(ArtifactInspectionError,"ARCHIVE_SPECIAL_FILE"):
            self.inspect(package)

    def test_duplicate_manifest_json_keys_are_rejected(self):
        raw=b'{"manifest_version":"0.1","manifest_version":"0.1"}'
        package=make_zip([("manifest.json",raw)])
        with self.assertRaisesRegex(ArtifactInspectionError,"MANIFEST_DUPLICATE_KEY"):
            self.inspect(package)

    def test_nonfinite_manifest_numbers_are_rejected(self):
        raw=json.dumps(MANIFEST).replace('"max_timeout_seconds": 10','"max_timeout_seconds": NaN').encode()
        package=make_zip([("manifest.json",raw)])
        with self.assertRaisesRegex(ArtifactInspectionError,"MANIFEST_NONFINITE_NUMBER"):
            self.inspect(package)

    def test_manifest_digest_mismatch_is_rejected(self):
        package=self.valid_package()
        with self.assertRaisesRegex(ArtifactInspectionError,"MANIFEST_DIGEST_MISMATCH"):
            self.inspect(package,manifest_digest="sha256:"+"f"*64)

    def test_oversized_package_is_rejected_before_zip_parsing(self):
        package=b"x"*100
        limits=ArchiveLimits(max_archive_bytes=10)
        with self.assertRaisesRegex(ArtifactInspectionError,"ARCHIVE_TOO_LARGE"):
            self.inspect(package,limits=limits)

    def test_entry_count_limit_is_enforced(self):
        package=make_zip([
            ("manifest.json",json.dumps(MANIFEST).encode()),
            ("payload/a",b"a"),("payload/b",b"b"),
        ])
        with self.assertRaisesRegex(ArtifactInspectionError,"ARCHIVE_ENTRY_COUNT"):
            self.inspect(package,limits=ArchiveLimits(max_entries=2))

    def test_actual_expansion_limit_is_enforced(self):
        package=make_zip([
            ("manifest.json",json.dumps(MANIFEST).encode()),
            ("payload/repeat.bin",b"z"*4096),
        ],compression=zipfile.ZIP_STORED)
        with self.assertRaisesRegex(ArtifactInspectionError,"ARCHIVE_FILE_TOO_LARGE"):
            self.inspect(package,limits=ArchiveLimits(max_file_bytes=2048))

    def test_compression_ratio_limit_is_enforced(self):
        package=make_zip([
            ("manifest.json",json.dumps(MANIFEST).encode()),
            ("payload/repeat.bin",b"z"*4096),
        ])
        with self.assertRaisesRegex(ArtifactInspectionError,"ARCHIVE_COMPRESSION_RATIO"):
            self.inspect(package,limits=ArchiveLimits(max_compression_ratio=2))

    def test_manifest_must_be_valid_utf8(self):
        package=make_zip([("manifest.json",b'{"bad":"\xff"}')])
        with self.assertRaisesRegex(ArtifactInspectionError,"MANIFEST_JSON_INVALID"):
            self.inspect(package)


if __name__ == "__main__":
    unittest.main()

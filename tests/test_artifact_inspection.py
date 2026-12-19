"""Adversarial tests for read-only .jskill archive inspection."""
import io
import json
import stat
import unittest
import zipfile

from jarvis_core.artifact_inspection import (
    ArchiveLimits, ArtifactInspectionError, inspect_skill_archive,
)
from jarvis_core.provenance import canonical_json, sha256_digest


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
        for name in ("/escape.txt","C:/escape.txt","payload/../escape.txt","payload\\escape.txt"):
            with self.subTest(name=name):
                package=make_zip([("manifest.json",json.dumps(MANIFEST).encode()),(name,b"x")])
                with self.assertRaises(ArtifactInspectionError):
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

import copy
import hashlib
import http.client
import io
import json
import shutil
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import artifacts
import fleet


def sha(value):
    return hashlib.sha256(value).hexdigest()


def candidate_source():
    return {"type": "ci-artifact", "workflow_id": 12, "workflow_path": ".github/workflows/ci.yml",
            "run_id": 42, "run_attempt": 2, "commit": "a" * 40,
            "artifacts": {arch: {"id": 50 + i, "name": "plugin-linux-" + arch,
                                  "digest": "sha256:" + "b" * 64,
                                  "expires_at": "2099-01-01T00:00:00Z", "sha256": "c" * 64}
                          for i, arch in enumerate(fleet.ARCHES)}}


class FakeAPI:
    def __init__(self, source, archive=None):
        self.source = source
        self.archive = archive
        self.after_download = lambda: None
        self.calls = []
        self.run = {"id": source["run_id"], "run_attempt": source["run_attempt"],
                    "workflow_id": source["workflow_id"], "path": source["workflow_path"],
                    "head_sha": source["commit"], "status": "completed", "conclusion": "success",
                    "repository": {"id": 100, "full_name": "owner/member"},
                    "head_repository": {"id": 100, "full_name": "owner/member"}}
        self.attempt = copy.deepcopy(self.run)
        self.workflow = {"id": source["workflow_id"], "path": source["workflow_path"]}
        self.artifact = {**source["artifacts"]["amd64"], "expired": False,
                         "workflow_run": {"id": source["run_id"], "head_sha": source["commit"],
                                          "repository_id": 100, "head_repository_id": 100}}
        self.listing = [copy.deepcopy(self.artifact)]

    def get(self, endpoint):
        self.calls.append(endpoint)
        if "/attempts/" in endpoint:
            return copy.deepcopy(self.attempt)
        if "/workflows/" in endpoint:
            return copy.deepcopy(self.workflow)
        if "/artifacts?" in endpoint:
            return {"artifacts": copy.deepcopy(self.listing)}
        if "/artifacts/" in endpoint:
            return copy.deepcopy(self.artifact)
        return copy.deepcopy(self.run)

    def download(self, endpoint, output):
        self.calls.append(endpoint)
        shutil.copyfile(self.archive, output)
        self.after_download()


class ActionsTests(unittest.TestCase):
    def setUp(self):
        self.source = candidate_source()
        self.api = FakeAPI(self.source)

    def check(self):
        return artifacts.check_snapshot(self.api, "owner/member", self.source, "amd64")

    def test_run_and_attempt_identity_rejected_independently(self):
        for target in ("run", "attempt"):
            for key, bad in {"id": 9, "run_attempt": 3, "workflow_id": 13,
                             "path": ".github/workflows/other.yml", "head_sha": "d" * 40,
                             "status": "in_progress", "conclusion": "failure",
                             "repository": {"id": 100, "full_name": "other/repo"},
                             "head_repository": {"id": 101, "full_name": "fork/member"}}.items():
                with self.subTest(target=target, key=key):
                    self.api = FakeAPI(self.source)
                    getattr(self.api, target)[key] = bad
                    with self.assertRaises(artifacts.VerificationError):
                        self.check()

    def test_artifact_detail_and_listing_are_both_checked(self):
        for location in ("detail", "listing"):
            for key, value in {"id": 59, "name": "plugin-linux-arm64", "digest": "sha256:" + "d" * 64,
                               "expires_at": "2098-01-01T00:00:00Z", "expired": True,
                               "workflow_run": {}}.items():
                with self.subTest(location=location, key=key):
                    self.api = FakeAPI(self.source)
                    item = self.api.artifact if location == "detail" else self.api.listing[0]
                    item[key] = value
                    with self.assertRaises(artifacts.VerificationError):
                        self.check()

    def test_workflow_path_is_checked_against_own_resource(self):
        self.api.workflow["path"] = ".github/workflows/release.yml"
        with self.assertRaisesRegex(artifacts.VerificationError, "workflow identity"):
            self.check()

    def test_expiry_is_checked_against_wall_clock(self):
        pin = self.source["artifacts"]["amd64"]
        pin["expires_at"] = self.api.artifact["expires_at"] = "2000-01-01T00:00:00Z"
        with self.assertRaisesRegex(artifacts.VerificationError, "expired"):
            artifacts.validate_artifact(self.api.artifact, pin, self.source, self.api.run)

    def test_duplicate_name_with_new_id_is_ambiguous(self):
        self.api.listing.append({**self.api.artifact, "id": 999})
        with self.assertRaisesRegex(artifacts.VerificationError, "ambiguous"):
            self.check()

    def test_missing_artifact_does_not_download(self):
        self.api.listing = []
        with self.assertRaisesRegex(artifacts.VerificationError, "missing"):
            artifacts.acquire_ci(self.api, "owner/member", self.source, "amd64", None)
        self.assertFalse(any(x.endswith("/zip") for x in self.api.calls))

    def test_source_has_both_architectures_and_frozen_hashes(self):
        artifacts.validate_source(self.source, fleet.ARCHES)
        for key, bad in {"name": "plugin-linux-arm64", "id": True,
                         "digest": "", "sha256": "", "expires_at": "2099-01-01"}.items():
            with self.subTest(key=key):
                changed = copy.deepcopy(self.source)
                changed["artifacts"]["amd64"][key] = bad
                with self.assertRaises(artifacts.VerificationError):
                    artifacts.validate_source(changed, fleet.ARCHES)

    def test_successful_download_and_rerun_during_download(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = b"exact CI binary"
            filename = "member-linux-amd64.so"
            archive = root / "fixture.zip"
            with zipfile.ZipFile(archive, "w") as package:
                package.writestr(filename, binary)
                package.writestr(filename + ".sha256", sha(binary) + "  " + filename)
                package.writestr(filename + ".abi.json", "{}")
            pin = self.source["artifacts"]["amd64"]
            pin["digest"] = "sha256:" + artifacts.digest(archive)
            pin["sha256"] = sha(binary)
            self.api = FakeAPI(self.source, archive)
            receipt = artifacts.acquire_ci(self.api, "owner/member", self.source, "amd64", root, filename)
            self.assertEqual((root / filename).read_bytes(), binary)
            self.assertEqual(receipt["plugin_sha256"], sha(binary))
            self.assertEqual(receipt["run_attempt"], 2)
            self.api.after_download = lambda: self.api.run.update(run_attempt=3)
            with self.assertRaisesRegex(artifacts.VerificationError, "run_attempt"):
                artifacts.acquire_ci(self.api, "owner/member", self.source, "amd64", root, filename)

    def test_wrong_archive_digest_and_binary_digest_fail_without_rebuild(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "fixture.zip"
            filename = "member-linux-amd64.so"
            with zipfile.ZipFile(archive, "w") as package:
                for suffix in ("", ".sha256", ".abi.json"):
                    package.writestr(filename + suffix, b"unexpected bytes")
            self.api = FakeAPI(self.source, archive)
            with self.assertRaisesRegex(artifacts.VerificationError, "archive SHA256"):
                artifacts.acquire_ci(self.api, "owner/member", self.source, "amd64", root, filename)
            self.source["artifacts"]["amd64"]["digest"] = "sha256:" + artifacts.digest(archive)
            self.api = FakeAPI(self.source, archive)
            with self.assertRaisesRegex(artifacts.VerificationError, "plugin SHA256"):
                artifacts.acquire_ci(self.api, "owner/member", self.source, "amd64", root, filename)

    def test_api_failure_has_no_fallback(self):
        with (tempfile.TemporaryDirectory() as directory,
              patch.object(fleet, "GitHub", return_value=self.api),
              patch.object(fleet, "command") as command):
            manifest = {"members": [{"repo": "owner/member", "artifact": "member-linux-{arch}.so",
                                      "source": self.source}]}
            self.api.get = lambda _: (_ for _ in ()).throw(artifacts.VerificationError("denied"))
            with self.assertRaisesRegex(artifacts.VerificationError, "denied"):
                fleet.acquire(manifest, "amd64", Path(directory))
            command.assert_not_called()

    def test_unsafe_ambiguous_or_wrong_architecture_archives(self):
        filename = "member-linux-amd64.so"
        entries = [filename, filename + ".sha256", filename + ".abi.json"]
        for extra in ("../escape", "/absolute", "a\\escape", filename, "member-linux-arm64.so"):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as directory:
                archive = Path(directory) / "fixture.zip"
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    with zipfile.ZipFile(archive, "w") as package:
                        for name in entries + [extra]:
                            entry = zipfile.ZipInfo()
                            entry.filename = name
                            package.writestr(entry, b"synthetic")
                with self.assertRaises(artifacts.VerificationError):
                    artifacts.extract_plugin(archive, directory, filename)


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.opener = Mock()
        self.open_patch = patch.object(fleet.urllib.request, "build_opener", return_value=self.opener)
        self.open_patch.start()
        self.addCleanup(self.open_patch.stop)
        self.inspect_patch = patch.object(fleet, "command", return_value='[{"State":{"Running":true}}]')
        self.inspect = self.inspect_patch.start()
        self.addCleanup(self.inspect_patch.stop)
        self.sleep_patch = patch.object(fleet.time, "sleep")
        self.sleep = self.sleep_patch.start()
        self.addCleanup(self.sleep_patch.stop)
        self.registry = {"nodes": [{"type": "example"}],
                         "builtins": {"endpoints": {"outProcessors": []}}}

    def test_connection_reset_then_ready(self):
        self.opener.open.side_effect = [ConnectionResetError("private transport detail"),
                                       io.BytesIO(json.dumps(self.registry).encode())]
        self.assertEqual(fleet.wait_for_registry("container", "12345", attempts=3), self.registry)
        self.assertEqual(self.opener.open.call_count, 2)
        self.assertEqual(self.inspect.call_count, 2)
        self.sleep.assert_called_once_with(0.2)

    def test_response_read_reset_or_incomplete_read_then_ready(self):
        for error in (ConnectionResetError(), http.client.IncompleteRead(b"private partial body")):
            with self.subTest(error=type(error).__name__):
                response = Mock()
                response.read.side_effect = error
                response.__enter__ = Mock(return_value=response)
                response.__exit__ = Mock(return_value=False)
                self.opener.open.side_effect = [response, io.BytesIO(json.dumps(self.registry).encode())]
                self.assertEqual(fleet.wait_for_registry("container", "12345", attempts=2), self.registry)

    def test_exhausted_retries_report_only_stage_and_exception_type(self):
        self.opener.open.side_effect = ConnectionResetError("private URL or error detail")
        with self.assertRaisesRegex(artifacts.VerificationError,
                                    r"after 3 attempts.*request: ConnectionResetError") as caught:
            fleet.wait_for_registry("container", "12345", attempts=3)
        self.assertNotIn("private", str(caught.exception))
        self.assertEqual(self.opener.open.call_count, 3)
        self.assertEqual(self.inspect.call_count, 3)
        self.assertEqual(self.sleep.call_count, 2)

    def test_process_stop_aborts_before_next_request(self):
        self.inspect.side_effect = ['[{"State":{"Running":true}}]', '[{"State":{"Running":false}}]']
        self.opener.open.side_effect = ConnectionResetError()
        with self.assertRaisesRegex(artifacts.VerificationError, "process stopped"):
            fleet.wait_for_registry("container", "12345", attempts=100)
        self.assertEqual(self.opener.open.call_count, 1)
        self.assertEqual(self.inspect.call_count, 2)

    def test_complete_malformed_json_is_not_retried(self):
        self.opener.open.return_value = io.BytesIO(b"not JSON")
        with self.assertRaises(json.JSONDecodeError):
            fleet.wait_for_registry("container", "12345", attempts=100)
        self.opener.open.assert_called_once()
        self.sleep.assert_not_called()

    def test_complete_wrong_registry_is_not_retried(self):
        self.opener.open.return_value = io.BytesIO(b'{"nodes":[]}')
        body = fleet.wait_for_registry("container", "12345", attempts=100)
        with self.assertRaises(KeyError):
            fleet.registry_check(body, {"nodes": ["example"], "outProcessors": []},
                                 {"nodes": [], "outProcessors": []})
        self.opener.open.assert_called_once()
        self.sleep.assert_not_called()


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.legacy = {"schema": "fleet-manifest/v1",
                       "abi": {"abi_id": "abi-" + "1" * 64, "lock_digest": "sha256:" + "2" * 64},
                       "runtime": {"image": "ghcr.io/killbus/rulego-server@sha256:" + "3" * 64,
                                   "rulegoRelease": "v1.0.0"},
                       "sdk": "ghcr.io/killbus/rulego-plugin-sdk@sha256:" + "4" * 64,
                       "members": [{"repo": "owner/" + name, "artifact": name + "-linux-{arch}.so",
                                    "source": {"type": "release", "tag": "v1.0.0",
                                               "sha256": {a: "5" * 64 for a in fleet.ARCHES}}}
                                   for name in ("one", "two", "three")],
                       "shared_packages": ["example/client"],
                       "expected": {"nodes": ["one", "two", "three"], "outProcessors": ["response"]}}
        self.modern = copy.deepcopy(self.legacy)
        self.modern["schema"] = "fleet-manifest/v2"
        self.modern["host_release"] = "plugin-abi-release.json"
        self.modern["runtime"]["host"] = "all-plugin"
        self.identity = {"abi_id": self.modern["abi"]["abi_id"], "abi": {
            "rulego_server": {"release_version": self.modern["runtime"]["rulegoRelease"]},
            "go": {"targets": [{"goarch": a, "platform": "linux/" + a} for a in fleet.ARCHES]}}}
        self.identity_bytes = (json.dumps(self.identity) + "\n").encode()
        self.modern["abi"]["abi_manifest_digest"] = "sha256:" + sha(self.identity_bytes)
        self.record = {**self.modern["abi"], "recipe_id": "recipe-" + "1" * 64,
                       "packaging_revision": "2" * 40, "sdk": self.modern["sdk"],
                       "runtime": {"all-plugin": self.modern["runtime"]["image"],
                                   "plugin": "ghcr.io/killbus/rulego-server@sha256:" + "4" * 64}}
        repos = [m["repo"] for m in self.modern["members"]]
        self.modern["compositions"] = [{"name": "family", "members": repos,
                                        "expected": self.modern.pop("expected")}]
        self.write_record()

    def write_record(self):
        (self.root / "plugin-abi-release.json").write_text(json.dumps(self.record))

    def test_legacy_manifest_and_build_stay_valid(self):
        self.assertIsNone(fleet.validate_manifest(self.legacy, self.root))
        self.legacy["members"][0]["source"] = {"type": "build", "commit": "a" * 40, "path": "plugin"}
        self.assertIsNone(fleet.validate_manifest(self.legacy, self.root))

    def test_modern_record_and_candidate_schema(self):
        self.modern["members"][0]["source"] = candidate_source()
        self.assertEqual(fleet.validate_manifest(self.modern, self.root), self.record)

    def test_host_record_mismatch_rejected(self):
        for key in ("abi_id", "lock_digest", "abi_manifest_digest", "sdk", "recipe_id",
                    "packaging_revision", "runtime"):
            with self.subTest(key=key):
                record = copy.deepcopy(self.record)
                record[key] = "mismatch"
                (self.root / "plugin-abi-release.json").write_text(json.dumps(record))
                with self.assertRaises(artifacts.VerificationError):
                    fleet.validate_manifest(self.modern, self.root)

    def test_wrong_variant_cannot_use_member_smoke_runtime(self):
        self.modern["runtime"]["image"] = self.record["runtime"]["plugin"]
        with self.assertRaisesRegex(artifacts.VerificationError, "runtime variant"):
            fleet.validate_manifest(self.modern, self.root)

    def test_current_contract_never_falls_back_to_legacy(self):
        self.legacy["abi"]["abi_manifest_digest"] = "sha256:" + "a" * 64
        with self.assertRaisesRegex(artifacts.VerificationError, "requires fleet-manifest/v2"):
            fleet.validate_manifest(self.legacy, self.root)

    def test_unknown_source_does_not_become_build(self):
        self.legacy["members"][0]["source"]["type"] = "typo"
        with self.assertRaisesRegex(artifacts.VerificationError, "unknown source"):
            fleet.validate_manifest(self.legacy, self.root)

    def test_composition_must_name_known_members_and_full_family(self):
        for selected in (["other/repo"], [self.modern["members"][0]["repo"]]):
            self.modern["compositions"][0]["members"] = selected
            with self.assertRaises(artifacts.VerificationError):
                fleet.validate_manifest(self.modern, self.root)

    def test_member_architecture_and_checksum_sidecars(self):
        filename = "example-linux-amd64.so"
        (self.root / filename).write_bytes(b"binary")
        actual = sha(b"binary")
        (self.root / (filename + ".sha256")).write_text(actual + "  " + filename + "\n")
        sidecar = {"abi_id": self.record["abi_id"], "platform": "linux/amd64",
                   "plugin_sha256": actual, "abi_manifest_digest": self.record["abi_manifest_digest"]}
        sidecar_path = self.root / (filename + ".abi.json")
        sidecar_path.write_text(json.dumps(sidecar))
        self.assertEqual(fleet.validate_plugin(self.modern, "amd64", self.root, filename, actual), actual)
        for key, value in {"abi_id": "abi-wrong", "platform": "linux/arm64",
                           "plugin_sha256": "0" * 64, "abi_manifest_digest": self.record["lock_digest"]}.items():
            with self.subTest(key=key):
                sidecar_path.write_text(json.dumps({**sidecar, key: value}))
                with self.assertRaises(artifacts.VerificationError):
                    fleet.validate_plugin(self.modern, "amd64", self.root, filename, actual)
        sidecar_path.write_text(json.dumps({**sidecar, "lock_digest": self.record["lock_digest"]}))
        self.assertEqual(fleet.validate_plugin(self.legacy, "amd64", self.root, filename), actual)
        (self.root / (filename + ".sha256")).write_text(actual + "  other.so")
        with self.assertRaisesRegex(artifacts.VerificationError, "checksum"):
            fleet.validate_plugin(self.modern, "amd64", self.root, filename)

    def inspected(self):
        return {"Os": "linux", "Architecture": "amd64", "Config": {"Labels": {
            "io.rulego.server.release": self.modern["runtime"]["rulegoRelease"],
            "io.rulego.image.variant": "plugin-runtime", "io.rulego.host": "all-plugin",
            "io.rulego.host.tags": "with_all", "io.rulego.abi.id": self.record["abi_id"],
            "io.rulego.abi.manifest.digest": self.record["abi_manifest_digest"],
            "io.rulego.recipe.id": self.record["recipe_id"], "io.rulego.abi.platform": "linux/amd64"}}}

    def test_runtime_actual_document_and_every_label(self):
        inspected = self.inspected()
        fleet.validate_runtime(self.modern, self.record, "amd64", inspected, self.identity_bytes)
        for key in inspected["Config"]["Labels"]:
            with self.subTest(key=key):
                broken = copy.deepcopy(inspected)
                broken["Config"]["Labels"][key] = "mismatch"
                with self.assertRaises(artifacts.VerificationError):
                    fleet.validate_runtime(self.modern, self.record, "amd64", broken, self.identity_bytes)
        with self.assertRaisesRegex(artifacts.VerificationError, "manifest digest"):
            fleet.validate_runtime(self.modern, self.record, "amd64", inspected, self.identity_bytes + b" ")
        with self.assertRaisesRegex(artifacts.VerificationError, "architecture"):
            fleet.validate_runtime(self.modern, self.record, "arm64", inspected, self.identity_bytes)

    def test_index_resolves_exact_unique_platform_child(self):
        image = self.modern["runtime"]["image"]
        child = {"platform": {"os": "linux", "architecture": "amd64"}, "digest": "sha256:" + "a" * 64}
        index = {"manifests": [child]}
        self.assertTrue(fleet.child_reference(image, index, "amd64").endswith(child["digest"]))
        for children in ([], [child, child]):
            with self.assertRaisesRegex(artifacts.VerificationError, "missing or ambiguous"):
                fleet.child_reference(image, {"manifests": children}, "amd64")

    def test_subset_registry_excludes_uninstalled_plugin(self):
        body = {"nodes": [{"type": "media"}], "builtins": {"endpoints": {"outProcessors": ["response"]}}}
        expected = {"nodes": ["media"], "outProcessors": ["response"]}
        absent = {"nodes": ["elasticsearchWrite"], "outProcessors": []}
        fleet.registry_check(body, expected, absent)
        body["nodes"].append({"type": "elasticsearchWrite"})
        with self.assertRaisesRegex(artifacts.VerificationError, "excluded"):
            fleet.registry_check(body, expected, absent)
        body["nodes"] = []
        with self.assertRaisesRegex(artifacts.VerificationError, "missing"):
            fleet.registry_check(body, expected, absent)

    def test_shared_package_identity_includes_hash_and_rejects_replacements(self):
        module_sum = "h1:" + "a" * 43 + "="
        line = f"\tdep\texample/client\tv1.0.0\t{module_sum}\n"
        metadata = {"owner/one": line, "owner/two": line}
        fleet.shared_identity(["example/client"], metadata, True)
        for other in (line.replace(module_sum, "h1:" + "b" * 43 + "="),
                      line + "\t=>\t../local\t(devel)\n", ""):
            with self.subTest(other=other), self.assertRaises(artifacts.VerificationError):
                fleet.shared_identity(["example/client"], {**metadata, "owner/two": other}, True)

    def test_modern_shared_identity_requires_version_and_checksum_in_every_binary(self):
        for line in ("dep example/client v1.0.0\n",
                     "dep example/client v1.0.0 h1:invalid\n",
                     "dep example/client (devel) h1:" + "a" * 43 + "=\n"):
            with self.subTest(line=line):
                metadata = {"owner/one": line, "owner/two": line}
                with self.assertRaisesRegex(artifacts.VerificationError, "version and checksum"):
                    fleet.shared_identity(["example/client"], metadata, True)
        # The older schema keeps its pre-migration comparison semantics.
        fleet.shared_identity(["example/client"],
                              {"owner/one": "dep example/client v1.0.0\n"}, False)


if __name__ == "__main__":
    unittest.main()

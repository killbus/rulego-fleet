#!/usr/bin/env python3
"""Verify a declared composition, preserving source and runtime identity."""

import argparse
import hashlib
import http.client
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from artifacts import (GitHub, VerificationError, acquire_ci, check_snapshot, digest,
                       matches, require, validate_source)

ARCHES = ("amd64", "arm64")
SHA = r"[0-9a-f]{64}"
DIGEST = "sha256:" + SHA
REPO = r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"
IMAGE = r"ghcr.io/killbus/[a-z0-9-]+@" + DIGEST


def read_json(path):
    with Path(path).open(encoding="utf-8") as stream:
        return json.load(stream)


def relative_path(value):
    require(isinstance(value, str) and value, "relative path missing")
    path = PurePosixPath(value)
    require(not path.is_absolute() and ".." not in path.parts and
            "\\" not in value and ":" not in value, "unsafe relative path")
    return path


def expected_registry(expected):
    require(isinstance(expected, dict), "expected registry missing")
    for key in ("nodes", "outProcessors"):
        entries = expected.get(key)
        require(isinstance(entries, list) and all(matches(x, r"[A-Za-z0-9_.-]+") for x in entries),
                f"invalid expected {key}")
        require(len(entries) == len(set(entries)), f"duplicate expected {key}")
    require(expected["nodes"], "expected nodes cannot be empty")


def validate_manifest(manifest, base):
    require(manifest.get("schema") in ("fleet-manifest/v1", "fleet-manifest/v2"),
            "unsupported manifest schema")
    modern = manifest["schema"] == "fleet-manifest/v2"
    abi, runtime = manifest["abi"], manifest["runtime"]
    require(matches(abi.get("abi_id"), "abi-" + SHA), "invalid ABI identity")
    require(matches(abi.get("lock_digest"), DIGEST), "invalid lock provenance digest")
    require(matches(runtime.get("image"), IMAGE), "runtime must be digest pinned")
    require(matches(runtime.get("rulegoRelease"), r"v[0-9]+.[0-9]+.[0-9]+(?:-[A-Za-z0-9.-]+)?"),
            "server release missing")
    require(matches(manifest.get("sdk"), r"ghcr.io/killbus/rulego-plugin-sdk@" + DIGEST),
            "SDK must be digest pinned")
    record = None
    if modern:
        require(matches(abi.get("abi_manifest_digest"), DIGEST), "ABI manifest digest missing")
        require(runtime.get("host") == "all-plugin", "v2 composition requires all-plugin host")
        path = Path(base) / str(relative_path(manifest.get("host_release")))
        require(path.resolve().is_relative_to(Path(base).resolve()), "host record escapes manifest directory")
        record = read_json(path)
        for key in ("abi_id", "lock_digest", "abi_manifest_digest"):
            require(record.get(key) == abi[key], f"host record {key} mismatch")
        require(matches(record.get("recipe_id"), "recipe-" + SHA), "host recipe missing")
        require(matches(record.get("packaging_revision"), r"[0-9a-f]{40}"), "host packaging revision missing")
        require(record.get("sdk") == manifest["sdk"], "host record SDK mismatch")
        require(isinstance(record.get("runtime"), dict) and
                record["runtime"].get(runtime["host"]) == runtime["image"],
                "host record runtime variant mismatch")
        require(runtime["host"] not in record.get("superseded_hosts", []), "selected host superseded")
    else:
        require("abi_manifest_digest" not in abi and "host_release" not in manifest and
                "compositions" not in manifest, "current host schema requires fleet-manifest/v2")

    members = manifest.get("members")
    require(isinstance(members, list) and members, "empty member set")
    repos, artifacts = [], []
    for member in members:
        repo, filename, source = member["repo"], member["artifact"], member["source"]
        require(matches(repo, REPO), "invalid member repository")
        require(isinstance(filename, str) and filename.count("{arch}") == 1 and
                matches(filename.replace("{arch}", "amd64"), r"[A-Za-z0-9_.-]+.so"),
                "invalid architecture artifact template")
        repos.append(repo)
        artifacts.append(filename)
        kind = source.get("type")
        require(kind in ("release", "build", "ci-artifact"), "unknown source type")
        if kind == "release":
            require(matches(source.get("tag"), r"[A-Za-z0-9_][A-Za-z0-9_./-]*"), "invalid release tag")
            require(all(matches(source.get("sha256", {}).get(a), SHA) for a in ARCHES),
                    "release hashes required for both architectures")
        elif kind == "build":
            require(matches(source.get("commit"), r"[0-9a-f]{40}"), "build commit must be pinned")
            relative_path(source.get("path", "."))
        else:
            require(modern, "CI candidates require fleet-manifest/v2")
            validate_source(source, ARCHES)
    require(len(repos) == len(set(repos)), "duplicate member repository")
    require(len(artifacts) == len(set(artifacts)), "duplicate artifact name")
    packages = manifest.get("shared_packages")
    require(isinstance(packages, list) and all(matches(x, r"[A-Za-z0-9_./-]+") for x in packages),
            "invalid shared packages")
    require(len(packages) == len(set(packages)), "duplicate shared package")
    if modern:
        compositions = manifest.get("compositions")
        require(isinstance(compositions, list) and compositions, "named compositions required")
        require("expected" not in manifest, "v2 registry belongs to named compositions")
        names = []
        for composition in compositions:
            require(matches(composition.get("name"), r"[a-z][a-z0-9-]*"), "invalid composition name")
            selected = composition.get("members")
            require(isinstance(selected, list) and selected and
                    len(selected) == len(set(selected)) and set(selected) <= set(repos),
                    "invalid composition member selection")
            expected_registry(composition.get("expected"))
            names.append(composition["name"])
        require(len(names) == len(set(names)), "duplicate composition name")
        require(any(set(c["members"]) == set(repos) for c in compositions),
                "a composition must prove the complete family")
    else:
        expected_registry(manifest.get("expected"))
    return record


def validate_plugin(manifest, arch, directory, filename, want_sha=None, checksum_required=True):
    directory = Path(directory)
    actual = digest(directory / filename)
    if want_sha is not None:
        require(actual == want_sha, "plugin SHA256 differs from manifest")
    if checksum_required:
        checksum = (directory / (filename + ".sha256")).read_text().strip()
        require(re.fullmatch(re.escape(actual) + r" [ *]" + re.escape(filename), checksum) is not None,
                "published checksum must identify exactly the selected binary")
    sidecar = read_json(directory / (filename + ".abi.json"))
    expected = {"abi_id": manifest["abi"]["abi_id"], "platform": f"linux/{arch}",
                "plugin_sha256": actual}
    identity = "abi_manifest_digest" if manifest["schema"] == "fleet-manifest/v2" else "lock_digest"
    expected[identity] = manifest["abi"][identity]
    for key, value in expected.items():
        require(sidecar.get(key) == value, f"plugin sidecar {key} mismatch")
    return actual


def command(args, cwd=None, retries=1):
    for attempt in range(retries):
        result = subprocess.run([str(x) for x in args], cwd=cwd, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=900, check=False)
        if result.returncode == 0:
            return result.stdout.decode()
        if attempt + 1 < retries:
            time.sleep(2 ** (attempt + 1))
    raise VerificationError(f"{args[0]} {args[1]} failed (exit {result.returncode})")


def acquire(manifest, arch, work):
    receipts, paths = [], {}
    for member in manifest["members"]:
        repo, source = member["repo"], member["source"]
        filename = member["artifact"].replace("{arch}", arch)
        directory = work / "acquire" / repo
        directory.mkdir(parents=True)
        kind, expected = source["type"], None
        receipt = {"repo": repo, "source": kind, "arch": arch, "filename": filename}
        if kind == "release":
            command(["gh", "release", "download", source["tag"], "--repo", repo,
                     "--dir", directory, "--clobber", "--pattern", filename,
                     "--pattern", filename + ".sha256", "--pattern", filename + ".abi.json"], retries=3)
            expected = source["sha256"][arch]
            receipt["tag"] = source["tag"]
        elif kind == "ci-artifact":
            receipt.update(acquire_ci(GitHub(), repo, source, arch, directory, filename))
            expected = source["artifacts"][arch]["sha256"]
        else:
            command(["git", "init", "-q", directory])
            command(["git", "remote", "add", "origin", f"https://github.com/{repo}.git"], cwd=directory)
            command(["git", "fetch", "-q", "--depth", "1", "origin", source["commit"]], cwd=directory)
            command(["git", "checkout", "-q", "FETCH_HEAD"], cwd=directory)
            require(command(["git", "rev-parse", "HEAD"], cwd=directory).strip() == source["commit"],
                    "build source mismatch")
            module = directory / source.get("path", ".")
            require(module.resolve().is_relative_to(directory.resolve()) and module.is_dir(),
                    "build module path missing or escapes source")
            output = directory / "dist"
            output.mkdir(exist_ok=True)
            output.chmod(0o777)
            command(["docker", "run", "--rm", "--platform", f"linux/{arch}",
                     "-e", "RULEGO_PLUGIN_SOURCE=/workspace/" + source.get("path", "."),
                     "-v", f"{directory}:/workspace:ro", "-v", f"{output}:/output",
                     manifest["sdk"], ".", f"/output/{filename}"])
            for suffix in ("", ".abi.json"):
                shutil.copyfile(output / (filename + suffix), directory / (filename + suffix))
            receipt["commit"] = source["commit"]
        receipt["plugin_sha256"] = validate_plugin(
            manifest, arch, directory, filename, expected, checksum_required=kind != "build")
        paths[repo] = directory / filename
        receipts.append(receipt)
    return paths, receipts


def child_reference(image, index, arch):
    if "manifests" not in index:
        require("config" in index and "layers" in index, "unknown OCI manifest")
        return image
    children = [item for item in index["manifests"] if item.get("platform", {}).get("os") == "linux"
                and item.get("platform", {}).get("architecture") == arch]
    require(len(children) == 1, "runtime index platform missing or ambiguous")
    require(matches(children[0].get("digest"), DIGEST), "invalid runtime child digest")
    return image.split("@")[0] + "@" + children[0]["digest"]


def validate_runtime(manifest, record, arch, inspected, identity_bytes=None):
    require(inspected.get("Os") == "linux" and inspected.get("Architecture") == arch,
            "runtime architecture mismatch")
    labels = inspected.get("Config", {}).get("Labels") or {}
    expected = {"io.rulego.server.release": manifest["runtime"]["rulegoRelease"]}
    if record:
        expected.update({"io.rulego.image.variant": "plugin-runtime",
                         "io.rulego.host": "all-plugin", "io.rulego.host.tags": "with_all",
                         "io.rulego.abi.id": record["abi_id"],
                         "io.rulego.abi.manifest.digest": record["abi_manifest_digest"],
                         "io.rulego.recipe.id": record["recipe_id"],
                         "io.rulego.abi.platform": f"linux/{arch}"})
        require(identity_bytes is not None and
                "sha256:" + hashlib.sha256(identity_bytes).hexdigest() == record["abi_manifest_digest"],
                "embedded ABI manifest digest mismatch")
        identity = json.loads(identity_bytes)
        require(identity.get("abi_id") == record["abi_id"], "embedded ABI ID mismatch")
        abi = identity["abi"]
        require(abi["rulego_server"]["release_version"] == manifest["runtime"]["rulegoRelease"],
                "embedded server release mismatch")
        targets = abi["go"]["targets"]
        require(sum(t.get("platform") == f"linux/{arch}" and t.get("goarch") == arch
                    for t in targets) == 1, "embedded ABI target mismatch")
    for key, value in expected.items():
        require(labels.get(key) == value, f"runtime label {key} mismatch")
    return expected


def inspect_runtime(manifest, record, arch, work):
    image = manifest["runtime"]["image"]
    index = json.loads(command(["docker", "buildx", "imagetools", "inspect", image, "--raw"], retries=3))
    child = child_reference(image, index, arch)
    command(["docker", "pull", "--platform", f"linux/{arch}", child], retries=4)
    inspected = json.loads(command(["docker", "image", "inspect", child]))[0]
    identity = None
    if record:
        container = command(["docker", "create", "--platform", f"linux/{arch}", child]).strip()
        try:
            copied = work / "plugin-abi.json"
            command(["docker", "cp", f"{container}:/usr/share/rulego/plugin-abi.json", copied])
            identity = copied.read_bytes()
        finally:
            command(["docker", "rm", "-f", container])
    labels = validate_runtime(manifest, record, arch, inspected, identity)
    return child, {"index": image, "child": child, "config_id": inspected["Id"], "labels": labels}


def registry_check(body, expected, absent):
    require(isinstance(body.get("nodes"), list), "registry node envelope missing")
    nodes = [x["type"] for x in body["nodes"]]
    processors = body["builtins"]["endpoints"]["outProcessors"]
    require(isinstance(processors, list), "registry processor envelope missing")
    for key, actual in (("nodes", nodes), ("outProcessors", processors)):
        for name in expected[key]:
            require(actual.count(name) == 1, f"registry {key} {name} missing or ambiguous")
        require(not (set(actual) & set(absent[key])), f"excluded {key} registered")
    return expected


def shared_identity(packages, metadata, modern):
    result = {}
    for package in packages:
        found = []
        for repo, text in metadata.items():
            lines = text.splitlines()
            for index, line in enumerate(lines):
                fields = line.split()
                if len(fields) >= 3 and fields[:2] == ["dep", package]:
                    if modern:
                        require(len(fields) == 4 and matches(fields[2], r"v[0-9][^\s]*") and
                                matches(fields[3], r"h1:[A-Za-z0-9+/]{43}="),
                                "shared module version and checksum must be present")
                    require(index + 1 == len(lines) or not lines[index + 1].lstrip().startswith("=>"),
                            "shared module replacement cannot establish declared package identity")
                    found.append((repo, "\t".join(fields[1:])))
        require(len(found) >= (2 if modern else 1), "declared shared package absent from enough members")
        require(len({repo for repo, _ in found}) == len(found), "ambiguous shared package metadata")
        require(len({line for _, line in found}) == 1, "shared package identity differs")
        result[package] = {"identity": found[0][1], "members": [repo for repo, _ in found]}
    return result


def wait_for_registry(container, port, attempts=100):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    last_failure = "not attempted"
    for attempt in range(attempts):
        require(json.loads(command(["docker", "inspect", container]))[0]["State"]["Running"],
                "composition process stopped before registry acceptance")
        stage = "request"
        try:
            with opener.open(f"http://127.0.0.1:{port}/api/v1/components", timeout=2) as response:
                stage = "response read"
                payload = response.read()
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead) as exc:
            # Startup can reset a connection directly, without urllib wrapping it.
            # Keep the same bounded retry for request and body transport failures.
            last_failure = f"{stage}: {type(exc).__name__}"
            if attempt + 1 < attempts:
                time.sleep(0.2)
            continue
        # A complete malformed response is a contract failure, not startup latency.
        return json.loads(payload)
    raise VerificationError(f"component registry did not become ready after {attempts} attempts "
                            f"(last transport failure: {last_failure})")


def verify_composition(manifest, composition, paths, metadata, image, arch, work):
    selected = composition["members"]
    data = work / composition["name"] / "data"
    plugins = data / "plugins"
    plugins.mkdir(parents=True)
    data.chmod(0o777)
    plugins.chmod(0o755)
    for index, repo in enumerate(selected):
        installed = plugins / f"{index:02d}-{repo.replace('/', '_')}.so"
        shutil.copyfile(paths[repo], installed)
        installed.chmod(0o644)
    container = command(["docker", "run", "--detach", "--platform", f"linux/{arch}",
                         "-p", "127.0.0.1::9090", "-v", f"{data}:/app/data", image]).strip()
    try:
        bound = json.loads(command(["docker", "inspect", container]))[0]
        port = bound["NetworkSettings"]["Ports"]["9090/tcp"][0]["HostPort"]
        body = wait_for_registry(container, port)
        all_expected = {key: set() for key in ("nodes", "outProcessors")}
        for group in manifest.get("compositions", [composition]):
            for key in all_expected:
                all_expected[key].update(group["expected"][key])
        absent = {key: names - set(composition["expected"][key]) for key, names in all_expected.items()}
        registry = registry_check(body, composition["expected"], absent)
        # Startup may include generated secrets. Inspect in memory; persist neither logs nor raw registry.
        logs = subprocess.run(["docker", "logs", container], capture_output=True, timeout=30, check=True)
        text = (logs.stdout + logs.stderr).decode(errors="replace")
        require(not re.search(r"plugin was built with a different version of package|failed to load plugin|"
                              r"load plugin.*(error|failed)", text, re.I), "plugin load error in startup log")
        require(json.loads(command(["docker", "inspect", container]))[0]["State"]["Running"],
                "composition process did not stay running")
        identities = shared_identity(manifest["shared_packages"], {r: metadata[r] for r in selected},
                                     manifest["schema"] == "fleet-manifest/v2")
        return {"name": composition["name"], "members": selected, "registry": registry,
                "shared_packages": identities, "startup": "passed"}
    finally:
        command(["docker", "rm", "-f", container])
        # The nonroot host owns newly generated data. Restore ownership so the
        # runner can remove its private test directory, including generated secrets.
        command(["docker", "run", "--rm", "--user", "0", "--entrypoint", "chown",
                 "-v", f"{data}:/cleanup", manifest["sdk"],
                 "-R", f"{os.getuid()}:{os.getgid()}", "/cleanup"])


def verify(manifest_path, arch):
    manifest = read_json(manifest_path)
    record = validate_manifest(manifest, Path(manifest_path).parent)
    require(platform.system() == "Linux" and platform.machine() ==
            {"amd64": "x86_64", "arm64": "aarch64"}[arch], "native Linux runner required")
    with tempfile.TemporaryDirectory(prefix="fleet-") as directory:
        work = Path(directory)
        # Nonroot runtime must traverse the temporary parent and composition directory.
        work.chmod(0o755)
        image, runtime = inspect_runtime(manifest, record, arch, work)
        command(["docker", "pull", "--platform", f"linux/{arch}", manifest["sdk"]], retries=4)
        paths, receipts = acquire(manifest, arch, work)
        metadata = {}
        for repo, path in paths.items():
            metadata[repo] = command(["docker", "run", "--rm", "--platform", f"linux/{arch}",
                                      "--entrypoint", "go", "-v", f"{path.parent}:/members:ro",
                                      manifest["sdk"], "version", "-m", f"/members/{path.name}"])
        compositions = manifest.get("compositions", [{"name": "family",
                                    "members": list(paths), "expected": manifest.get("expected")}])
        results = [verify_composition(manifest, c, paths, metadata, image, arch, work) for c in compositions]
        # The same run may have been rerun while containers were being checked.
        for member in manifest["members"]:
            if member["source"]["type"] == "ci-artifact":
                check_snapshot(GitHub(), member["repo"], member["source"], arch)
        return {"schema": "fleet-evidence/v1", "manifest_sha256": digest(manifest_path),
                "verified_at": datetime.now(timezone.utc).isoformat(), "arch": arch,
                "host_record_sha256": digest(Path(manifest_path).parent / manifest["host_release"]) if record else None,
                "abi": manifest["abi"], "runtime": runtime, "members": receipts,
                "compositions": results, "status": "passed"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("validate", "verify", "probe"))
    parser.add_argument("--manifest", default="manifest.json")
    parser.add_argument("--arch", choices=ARCHES, default="amd64")
    parser.add_argument("--output")
    args = parser.parse_args()
    try:
        if args.operation == "validate":
            validate_manifest(read_json(args.manifest), Path(args.manifest).parent)
            result = {"schema_validation": "passed"}
        elif args.operation == "probe":
            fixture = read_json(args.manifest)
            require(matches(fixture.get("repo"), REPO), "invalid probe repository")
            validate_source(fixture["source"], (args.arch,))
            result = acquire_ci(GitHub(), fixture["repo"], fixture["source"], args.arch, None)
            result["scope"] = "Actions metadata and archive download access only"
        else:
            result = verify(args.manifest, args.arch)
        rendered = json.dumps(result, indent=2) + "\n"
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        print(rendered)
    except (VerificationError, KeyError, TypeError, ValueError, OSError,
            zipfile.BadZipFile, subprocess.SubprocessError) as exc:
        # Unexpected parser/transport errors may include raw responses or signed download URLs.
        detail = str(exc) if isinstance(exc, VerificationError) else type(exc).__name__
        print(f"fleet verification failed: {detail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

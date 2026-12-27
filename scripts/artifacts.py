"""Acquire immutable GitHub Actions archives without substituting rebuilt bytes."""

import hashlib
import json
import re
import stat
import subprocess
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath


class VerificationError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise VerificationError(message)


def digest(path):
    result = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def timestamp(value):
    require(isinstance(value, str), "artifact expiry must be an ISO timestamp")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        require(result.tzinfo is not None, "artifact expiry must include timezone")
        return result
    except ValueError as exc:
        raise VerificationError("invalid artifact expiry") from exc


def positive_id(value):
    return type(value) is int and value > 0


def validate_source(source, arches):
    require(matches(source.get("commit"), r"[0-9a-f]{40}"), "CI head commit must be pinned")
    for key in ("run_id", "run_attempt", "workflow_id"):
        require(positive_id(source.get(key)), f"invalid CI {key}")
    require(matches(source.get("workflow_path"), r".github/workflows/[A-Za-z0-9_.-]+.ya?ml"),
            "CI workflow path must be pinned")
    require(isinstance(source.get("artifacts"), dict), "CI artifacts must be architecture keyed")
    for arch in arches:
        item = source["artifacts"].get(arch, {})
        require(positive_id(item.get("id")), "invalid artifact ID")
        require(item.get("name") == f"plugin-linux-{arch}", "artifact architecture/name mismatch")
        require(matches(item.get("digest"), r"sha256:[0-9a-f]{64}"), "archive digest must be pinned")
        require(matches(item.get("sha256"), r"[0-9a-f]{64}"), "plugin SHA256 must be pinned")
        timestamp(item.get("expires_at"))
    require(len({source["artifacts"][arch]["id"] for arch in arches}) == len(arches),
            "architectures must select distinct artifact IDs")


def validate_run(run, repo, source):
    expected = {
        "id": source["run_id"], "run_attempt": source["run_attempt"],
        "workflow_id": source["workflow_id"], "path": source["workflow_path"],
        "head_sha": source["commit"], "status": "completed", "conclusion": "success",
    }
    for key, value in expected.items():
        require(run.get(key) == value, f"CI run {key} mismatch")
    require(run.get("repository", {}).get("full_name") == repo, "CI repository mismatch")
    require(run.get("head_repository", {}).get("full_name") == repo, "CI head repository mismatch")
    require(positive_id(run.get("repository", {}).get("id")), "CI repository identity missing")


def validate_artifact(artifact, pin, source, run, now=None):
    for key in ("id", "name", "digest", "expires_at"):
        require(artifact.get(key) == pin[key], f"artifact {key} mismatch")
    require(artifact.get("expired") is False, "artifact expired or expiry unknown")
    require(timestamp(pin["expires_at"]) > (now or datetime.now(timezone.utc)), "artifact expired")
    workflow_run = artifact.get("workflow_run") or {}
    for key, value in {"id": source["run_id"], "head_sha": source["commit"],
                       "repository_id": run["repository"]["id"],
                       "head_repository_id": run["repository"]["id"]}.items():
        require(workflow_run.get(key) == value, f"artifact workflow_run {key} mismatch")


class GitHub:
    """gh keeps auth in the process environment; errors never echo signed URLs."""

    def _request(self, endpoint, output=None):
        require(matches(endpoint, r"repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/[A-Za-z0-9_/?=&.-]+"),
                "unexpected Actions API endpoint")
        for attempt in range(3):
            with (Path(output).open("wb") if output else tempfile.TemporaryFile()) as stream:
                result = subprocess.run(
                    ["gh", "api", "--hostname", "github.com",
                     "-H", "X-GitHub-Api-Version: 2022-11-28", endpoint],
                    stdout=stream, stderr=subprocess.PIPE, timeout=300, check=False,
                )
                if result.returncode == 0:
                    if output:
                        return None
                    stream.seek(0)
                    return json.load(stream)
            error = result.stderr.decode(errors="replace")
            retryable = re.search(r"HTTP (429|5[0-9]{2})|connection|TLS handshake|timeout", error, re.I)
            if retryable and attempt < 2:
                time.sleep(2 ** (attempt + 1))
                continue
            raise VerificationError(
                "GitHub Actions metadata/download request failed; verify Actions read access "
                "on the member repository and artifact retention (no rebuild fallback)"
            )

    def get(self, endpoint):
        return self._request(endpoint)

    def download(self, endpoint, output):
        self._request(endpoint, output)


def check_snapshot(api, repo, source, arch):
    root = f"repos/{repo}/actions"
    run = api.get(f"{root}/runs/{source['run_id']}")
    validate_run(run, repo, source)
    attempt = api.get(f"{root}/runs/{source['run_id']}/attempts/{source['run_attempt']}")
    validate_run(attempt, repo, source)
    workflow = api.get(f"{root}/workflows/{source['workflow_id']}")
    require(workflow.get("id") == source["workflow_id"] and
            workflow.get("path") == source["workflow_path"], "workflow identity mismatch")
    pin = source["artifacts"][arch]
    found = []
    page = 1
    while True:
        listing = api.get(f"{root}/runs/{source['run_id']}/artifacts?per_page=100&page={page}")
        entries = listing.get("artifacts")
        require(isinstance(entries, list), "invalid artifact listing")
        found.extend(x for x in entries if x.get("id") == pin["id"] or x.get("name") == pin["name"])
        if len(entries) < 100:
            break
        page += 1
        require(page <= 100, "artifact listing exceeds bounded pagination")
    require(len(found) == 1, "artifact missing or ambiguous in pinned run")
    validate_artifact(found[0], pin, source, run)
    detail = api.get(f"{root}/artifacts/{pin['id']}")
    validate_artifact(detail, pin, source, run)
    return {"repo": repo, "workflow_id": source["workflow_id"],
            "workflow_path": source["workflow_path"], "run_id": source["run_id"],
            "run_attempt": source["run_attempt"], "head_sha": source["commit"],
            "arch": arch, "artifact": {key: pin[key] for key in
                                        ("id", "name", "digest", "expires_at")}}


def extract_plugin(archive, directory, filename):
    """Read exactly one flat artifact triplet, never extract archive paths."""
    wanted = {filename, filename + ".sha256", filename + ".abi.json"}
    with zipfile.ZipFile(archive) as package:
        names = package.namelist()
        require(len(names) == len(set(names)), "duplicate archive entries")
        selected = {}
        for entry in package.infolist():
            path = PurePosixPath(entry.filename)
            require(not path.is_absolute() and ".." not in path.parts and
                    "\\" not in entry.orig_filename, "unsafe archive path")
            require(not stat.S_ISLNK(entry.external_attr >> 16), "archive symlink rejected")
            if entry.is_dir():
                continue
            if path.name.endswith((".so", ".so.sha256", ".so.abi.json")):
                require(entry.filename in wanted, "unexpected plugin in architecture archive")
                require(entry.file_size <= 512 * 1024 * 1024, "plugin archive entry too large")
                selected[entry.filename] = entry
        require(set(selected) == wanted, "artifact triplet missing")
        for name, entry in selected.items():
            (Path(directory) / name).write_bytes(package.read(entry))


def acquire_ci(api, repo, source, arch, directory, filename=None):
    """filename=None probes archive access only, without claiming plugin acceptance."""
    receipt = check_snapshot(api, repo, source, arch)
    pin = source["artifacts"][arch]
    with tempfile.TemporaryDirectory() as work:
        archive = Path(work) / "artifact.zip"
        api.download(f"repos/{repo}/actions/artifacts/{pin['id']}/zip", archive)
        require("sha256:" + digest(archive) == pin["digest"], "archive SHA256 mismatch")
        require(check_snapshot(api, repo, source, arch) == receipt, "CI artifact changed during download")
        if filename:
            extract_plugin(archive, directory, filename)
            require(digest(Path(directory) / filename) == pin["sha256"], "CI plugin SHA256 mismatch")
            receipt["plugin_sha256"] = pin["sha256"]
    return receipt

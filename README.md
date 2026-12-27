# rulego-fleet

The RuleGo ecosystem ships as a **composition**: a core runtime image, an ABI
contract it was built against, and a set of plugins loaded into it at
runtime. No single repository releases that composition - each member ships
its own bytes - so the composition itself had no identity. This repository
is that identity: it **names the set** (a manifest) and **proves the
composition proposition** at the named coordinates.

## The proposition

> For the member set declared in a manifest, loaded together into the pinned
> runtime image, the process starts and stays up cleanly, every declared node
> type and response processor registers, and no shared Go package appears at
> two different versions in one process.

That is the only kind of statement this repository makes. A sentence that
goes green on the bytes of exactly one member repository is a member's
statement and does not belong here; a sentence that needs bytes from two or
more coordinates belongs here.

## Boundary

| in scope | out of scope |
| --- | --- |
| assertions over the set: clean startup, co-load, co-register, shared-package identity | any single-member assertion (member gates: own bytes, own sidecar, own registration, own unit tests) |
| the manifest: which coordinates form the current set, per arch | the ABI contract itself (`plugin-abi.lock`, owned by `rulego-server-docker`) |
| readback of the running process (`/api/v1/components`, `go version -m`, startup logs) | building or signing shipping bytes; publishing any release |
| re-verification of a batch after migration; onboarding a new member; re-running the set on a runtime upgrade | member repository changes of any kind; core repository changes |
|  | per-plugin functional and flow behavior (member e2e covers it; for the v1.0.0 batch, `rulego-engineering` task 10-20 step 4.3) |

## Position

This repository depends on every member and on the contract and runtime
images; **nothing in a release path depends on it.** No member `release.yml`,
no member CI job, no core workflow reads a run of this repository. The
consumers of its evidence are the batch dispatcher (a human approval
checklist item: the latest fleet run over this batch's set is green) and the
next manifest's author (who diffs against it).

Consequence, stated plainly: a red fleet run never blocks a member's
release. It blocks the *next* dispatch decision - the cost of placing the
set's evidence where the set, not a member, is the subject.

## Manifest

`manifest.json` identifies the current composition; its history identifies earlier
sets. Member binary names contain an `{arch}` placeholder and every advertised
architecture has its own immutable coordinates.

`fleet-manifest/v1` retains the legacy contract: `abi.abi_id` and
`abi.lock_digest` match the old sidecars; `runtime.image` and
`runtime.rulegoRelease` name the host; `sdk` is digest pinned; `expected`
declares one complete registry. Existing release and build inputs retain their
meaning. V1 does not establish the newer embedded-manifest/host-variant proof.

`fleet-manifest/v2` adds the current host publication contract:

- `host_release` is the relative path to the unchanged host-owned publication
  record. Its ABI ID, lock provenance digest and `abi_manifest_digest` must
  agree with `abi`, and its SDK pin must equal `sdk`.
- `runtime.host` selects `all-plugin`. `runtime.image` must equal that variant
  in the record's runtime map. A member smoke's different runtime variant is
  permitted by the shared ABI; it does not replace this composition runtime.
- Binary sidecars match `abi_id`, `abi_manifest_digest`, platform and their
  actual binary SHA256. The whole-lock digest is release provenance, distinct
  from the digest of the ABI identity document embedded in SDK/runtime images.
- `compositions[]` contains unique `name`, `members` (repository selectors) and
  `expected` (`nodes` and `outProcessors`) fields. At least one entry includes
  the full family. Other entries prove exact subsets in separate processes;
  registry names declared only by other sets must be absent from that subset.

Member `source.type` selects exactly one acquisition method:

| Source | Required identity | Meaning |
| --- | --- | --- |
| `release` | `tag`, `sha256.amd64`, `sha256.arm64` | Published binary plus checksum and ABI sidecar; bytes must match the manifest. |
| `build` | Forty-character `commit`, module `path` (default `.`) | Transient source-build composition evidence using the pinned SDK; explicitly marked as built in the receipt. |
| `ci-artifact` (v2) | `workflow_id`, `workflow_path`, `run_id`, `run_attempt`, `commit`, architecture-specific `artifacts` | Exact bytes of an existing successful CI attempt, without rebuilding. |

Each `ci-artifact` entry in `source.artifacts.amd64` and `.arm64` contains:

| Field | Identifies |
| --- | --- |
| `id` | Numeric Actions artifact ID |
| `name` | `plugin-linux-<arch>` |
| `digest` | `sha256:<hex>` of the downloaded ZIP archive |
| `expires_at` | Exact timezone-qualified expiry returned by GitHub |
| `sha256` | SHA256 of the selected `.so`, distinct from the archive digest |

The verifier reads the current run, specified attempt, workflow, run artifact
listing and artifact details. Repository, head repository, commit, workflow,
success, attempt, unique artifact and live expiry must all match. It repeats
the metadata check after download and after composition verification. A rerun,
expired archive, access denial or mismatch fails; it never selects a substitute
release or builds a candidate. Publication remains external to this repository;
the receipt identifies the precise checked bytes, not a lock on future reruns.

`shared_packages` declares modules whose complete dependency identity (version
and module hash) must agree across selected members. Current-schema assertions
require the module in at least two members of each named composition.

## Verification

`python3 scripts/fleet.py validate` checks manifest/host-record consistency.
`python3 -m unittest discover -s tests -p 'test_*.py'` exercises acquisition
failures, identity mismatches, archive handling and registry boundaries without
network or Docker. Native verification runs as
`python3 scripts/fleet.py verify --arch <amd64|arm64> --output <receipt.json>`.

The native jobs acquire the declared member bytes, resolve the pinned runtime
index to one platform child and load each named set in its own process. V2
checks the runtime host, tags, image variant, ABI, recipe, release and platform
labels, plus the digest and contents of its actual embedded ABI identity
document. It then reads the component registry, inspects startup for plugin
errors and compares shared module identities using the pinned SDK. Receipts
record the index and child coordinates, member hashes/source identities and
each composition result. Raw startup logs and generated secrets are not retained.

The Actions access workflow is a separate, bounded capability probe. It runs
on same-repository pull requests affecting the probe, or by workflow dispatch
with a repository-local fixture path. It uses only the job's `github.token`
with `actions: read` and `contents: read`; success proves metadata and archive
download access for that fixture, not a migration composition. The frozen
fixture is perishable and an expired fixture fails visibly. Foreign pull
requests run the deterministic contract tests; skipped native jobs are not
composition acceptance.

## Provenance

Created 2026-10-24, out of the RuleGo v1.0.0 multi-repo upgrade
(`rulego-engineering` task `10-20-rulego-v1-upgrade`): the co-existence
assertion had lived inside two members' release gates, each downloading
already-published siblings, and a synchronized ABI migration deadlocked on
exactly that cycle. The decision record - options, the member/composition
split, the rejected candidates, and the boundary ruling for this
repository - is in that task's
`research/coexistence-gate-verdict.md`.

## License

MIT - see [LICENSE](LICENSE).

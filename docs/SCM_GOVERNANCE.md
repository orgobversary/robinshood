# Source control and release governance

## Protected main and maintainer review

All changes to `main` go through a pull request. The active `main-protection`
ruleset targets the default branch, blocks deletion and force pushes, requires
linear history and resolved review threads, and allows squash merges only.
Its bypass list is empty. The PR branch must be current with the base branch.
These settings can be inspected in the [main ruleset](https://github.com/orgobversary/robinshood/rules/28786246).

The required approving review count is zero. A sole maintainer can review the
complete diff, record the evidence on their own PR and authorize a squash
merge. This process provides an audit trail but cannot establish independent
human review. Identify any outside review that actually occurred. Recheck
the diff and checks after every change to the candidate. After merging, record
the squash commit on main as the reference for a release or rollback.

## Branches and commits

Use one branch per assigned phase or independent change. Name human-created
branches `<type>/<short-kebab-case-description>`. Use `feat` for features,
`fix` for corrections, `docs` for documentation, `test` for tests, `ci` for
automation, `chore` for maintenance, `release` for release preparation and
`revert` for rollbacks. Examples include `docs/scm-governance` and
`chore/pin-ci-dependencies`. Dependabot manages its own branch names.

Use Conventional Commits for commit subjects and the PR title that will become
the squash subject. Write an imperative summary after the type and optional
scope, as in `docs(scm): document release tag policy`. Mark a breaking change
with `!` after the type or scope and explain the migration in the PR. Inspect
the final squash subject before merging.

### Synchronize a branch

Start with a clean working tree. Review local changes before switching
branches. Fast-forward local main to the fetched remote and branch from it.

```bash
git status --short --branch
git fetch origin
git switch main
git merge --ff-only origin/main
git rev-parse HEAD
git switch -c docs/example-change
```

If the fast-forward fails, inspect `git log --left-right --oneline main...origin/main`
and preserve the local work. To bring an existing PR branch up to date, run
the following on that branch. A merge from main on the topic branch preserves
its published history. The PR will still land on main as one squash commit.

```bash
git status --short --branch
git fetch origin
git merge origin/main
```

Resolve conflicts and repeat the relevant checks. When authorized to update
the PR, push the topic branch using a normal push. After the squash merge,
repeat the fast-forward sequence on main and verify the merged SHA.

## Required checks and failure diagnosis

GitHub requires these exact contexts from GitHub Actions. Preserve their
spelling when editing the [CI workflow](../.github/workflows/ci.yml) or
[Security workflow](../.github/workflows/security.yml).

| Workflow | Required contexts |
| --- | --- |
| CI | `tests (3.10)`, `tests (3.11)`, `tests (3.12)`, `tests (3.13)`, `tests (3.14)`, `quality`, `packages` |
| Security | `scan` |

1. Inspect the current candidate and required results. Substitute the PR number
   and the failing Actions run ID in the commands below.

   ```bash
   gh pr view PR_NUMBER --json headRefOid,baseRefName,mergeStateStatus,reviewDecision
   gh pr checks PR_NUMBER --required
   gh run view RUN_ID --log-failed
   ```

2. Read the first failing step. Reproduce a matrix failure with its Python
   version. For `quality`, run the failing lint, format or typing command.
   For `packages`, check the build, metadata, distribution verification,
   fresh-wheel installation and build record upload. For `scan`, distinguish
   a Bandit finding, advisory, secret scan finding or tool failure.
   The definitions above contain the exact commands.
3. If a required context is missing, inspect the workflow trigger, job name,
   matrix label, event and run associated with the current PR. A stale passing
   run can belong to an earlier revision. If the base advanced, synchronize the
   topic branch. If checks pass but merging is blocked, inspect unresolved
   review conversations and the effective ruleset.
4. Fix reproducible failures on the topic branch. Retry a transient runner or
   service failure after recording its cause. Attach sanitized commands, exit
   codes, run links, and outstanding limitations to the PR. Keep required
   checks, coverage thresholds and security gates in force throughout.

## Dependency updates

Hosted CI installs the exact version in `.uv-version` using a SHA-pinned
`setup-uv` action. Jobs check the lock and synchronize selected groups with
`--locked`; matrix jobs explicitly select and verify their interpreter.
Package builds remain isolated, and the clean-wheel script independently tests
the public pip core, TUI and analytics installations. The security job audits a locked
export of third-party dependencies for the application, analytics and legacy
`dev` extras. Bandit and the secret scan remain separate checks.

Keep `constraints/ci.txt` and the public `dev` extra for existing pip consumers
until their uses are independently reviewed. Dependabot's pip and Actions
ecosystems remain enabled. Review shared setup actions across all consumers.
Include the release-only artifact transfer when reviewing the download
action, as in [PR #4](https://github.com/orgobversary/robinshood/pull/4).

For each Dependabot or manual update, inspect the manifest or workflow diff,
upstream release notes and compatibility requirements. Record old and new
versions, why the update is needed, and which jobs use it. Verify action pins
against the upstream release commit. Review Python changes against the
[approved CI constraints](../constraints/ci.txt), supported versions and
core/TUI installation boundaries. Record any changed transitive or build
dependencies that affect the result.

Map each changed step to a workflow event. The package job exercises the wheel
and sdist on PRs. Artifact upload and download run together only in the
[tag-triggered release workflow](../.github/workflows/release.yml). For changes
to either action, review both ends and rehearse a two-job transfer without
publishing. Compare filenames and SHA-256 digests before and after download.
Document release-only steps that still lack execution evidence. When another
migration supersedes an update, identify all consumers before closing its PR.

## Distribution verification

The CI `packages` and tag-only `package` jobs use the same
[local verification steps](../CONTRIBUTING.md#building-distributions).
The verifier accepts a fresh directory with one pure Python wheel and
one source archive. It reads regular files without extracting members.
The 32 MiB limit applies separately to each input, the expanded source
archive and the total uncompressed wheel contents. The verifier checks
the package version, metadata, entry point, extras, license, RECORD hashes
and runtime sources. The source
archive must also contain the tests, shared fixtures, scripts, lab guide
and lock inputs. An unexpected file or mismatch stops the job.

Download `build-evidence` from the exact successful run. The requested
retention period is 14 days. Keep a separate reviewed copy when longer
retention is required.

| File | Contents and limits |
| --- | --- |
| `build.json` | Checked-out SHA, version, optional tag, Python and uv versions, and SHA-256 digests of the lock, SBOM and distributions. PR workflows can check out a synthetic merge commit. Use the push run for the exact topic or main commit. |
| `SHA256SUMS` | Wheel and source filenames and digests for this build. Compare bytes from this run. Rebuilding can change timestamps. |
| `dependencies.cdx.json` | Pinned uv's experimental CycloneDX 1.5 export of locked core, TUI and analytics dependencies across supported environments. Excludes the public development extra, engineering groups and system tools. Platform alternatives may appear together. Time and serial number vary. |

The verifier checks the SBOM format, generator, project and expected runtime
components. Full SBOM schema validation is outside its scope. These
unsigned records depend on the integrity of the checkout, builder
and workflow. A checksum comparison detects changes relative to those records.

Only the tag workflow uploads `distributions` for the separate draft job,
also with a 14-day retention request. The receiving job accepts only the two
expected regular filenames and checks their bytes against the package job's
SHA-256 outputs. A missing digest, extra file or mismatch stops drafting.
Only the final draft step receives the GitHub token as `GH_TOKEN`. Build
records stay separate from release assets. Pull requests do not trigger
the tag-only transfer or create a draft.

## Release tags

Use an annotated `vMAJOR.MINOR.PATCH` tag for a stable release, for example
`v0.2.0`. The maintainer verifies the version in the package, the changelog,
and the approved main commit's SHA and checks before authorizing a tag push.
The workflow listens for `v*` and compares the tag with the package version.
A matching tag triggers draft creation. Review the draft notes, wheel, sdist
and digests before separately authorizing publication. Keep published tags
fixed. Ship a correction under a new version.

### Active release tag ruleset

The maintainer activated the [release-tag-protection ruleset](https://github.com/orgobversary/robinshood/rules/28806620)
for tags matching `v*`. It blocks updates, force pushes and deletions, with
no bypass actors. Users with existing tag-creation permission can create new
release tags. The maintainer verifies the release commit before creating the
tag and reviews release assets before publication.

The following configuration records the active settings.

```json
{
  "name": "release-tag-protection",
  "target": "tag",
  "enforcement": "active",
  "bypass_actors": [],
  "conditions": {
    "ref_name": {
      "include": ["refs/tags/v*"],
      "exclude": []
    }
  },
  "rules": [
    {"type": "update"},
    {"type": "deletion"},
    {"type": "non_fast_forward"}
  ]
}
```

## Reverting a merged change

Find the offending squash commit on main and inspect it with `git show`.
Start from synchronized main on a new rollback branch. Substitute the actual
squash SHA for the placeholder.

```bash
git switch -c revert/example-change
git revert SQUASH_COMMIT_SHA
```

If later work depends on the change, inspect conflicts and test the combined
result. Use `git revert --abort` if an in-progress conflict needs reassessment.
Open a rollback PR linking the original PR and squash SHA. Record the failure,
the behavior being restored, any data or release effects that require separate
action, and the verification results. Resolve review threads and pass the same
eight checks before the maintainer squash-merges the rollback. Record its new
main SHA. A revert preserves published history and does not withdraw a shipped
distribution. Release a new patch version when consumers need corrected bytes.

# Rootless Podman validation

This is a disposable development validation environment, not an installation
or deployment requirement. The ordinary CLI and optional TUI installation paths
in [INSTALL.md](../INSTALL.md) remain supported.

## Inputs and boundaries

The Containerfile pins the Linux **amd64** manifests for the Docker Official
Python 3.12.16 slim image and the Astral uv 0.11.33 image. Python 3.12 is the
project's default development version and slim avoids unnecessary system
packages. The uv binary comes from the pinned upstream image; its version is
checked against `.uv-version`. Both manifests were checked against their
upstream registries. Updating either digest requires a reviewed rebuild.
Other architectures require separately verified digests.

The build reads the allowlisted source, tests, metadata, lock, installer,
distribution verifier, both wheel checks and the
[offline lab guide](../labs/intelligence/README.md) used by the tests.
Only that Markdown file is copied from the lab directory.
`.containerignore` excludes other top-level paths, generated Python metadata,
common credential files and cases. `COPY` separately restricts image inputs.
Do not place credentials, evidence, API keys or unrelated local data in the
allowlisted source or test directories: filename filters cannot detect every
secret. For a committed revision, the `git archive` build below sends only
tracked files. Review tracked files before building. No local home directory,
environment file or evidence directory is mounted into the container.

The build needs network access to retrieve the two pinned images, locked Python
packages and the constrained isolated build backend. The lock and image
digests constrain inputs, but package indexes must remain available. The image
contains no deliberately installed optional OSINT binaries. It runs as UID and
GID 10001. The smoke environments use locked dependencies and the locally built
wheel; this does not test the latest packages from a public pip installation.

## Fedora Silverblue and Toolbox

Run these commands as your normal user in a host terminal. From a Toolbox
where `flatpak-spawn --host` is available, prefix each `podman` command with
`flatpak-spawn --host`; the checkout must be accessible at the same path on
the host. Confirm rootless mode; do not use `sudo` or `--privileged`.

```sh
podman info --format '{{.Host.Security.Rootless}}'
git status --short --branch
git rev-parse HEAD
git archive HEAD | podman build --platform linux/amd64 \
  -t localhost/robinshood-validation:local -f Containerfile -
podman image inspect localhost/robinshood-validation:local \
  --format '{{.Id}} {{.Size}} {{.Config.User}} {{.Architecture}}'
```

`git archive HEAD` intentionally excludes uncommitted work. To test a reviewed
uncommitted change, build with `podman build --platform linux/amd64 -t
localhost/robinshood-validation:local -f Containerfile .` after reviewing the
entire allowlisted context. Build only trusted source and dependency inputs.

Run the offline behavioral suite with a read-only root filesystem and a
temporary writable directory. The run does not pull images or use a network;
it does not inherit your environment or mount the checkout.

```sh
podman run --rm --pull=never --network=none --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,size=128m --cap-drop=all \
  --security-opt=no-new-privileges \
  -e UV_OFFLINE=1 -e UV_CACHE_DIR=/tmp/uv-cache \
  -e PYTHONDONTWRITEBYTECODE=1 -e 'PYTEST_ADDOPTS=-p no:cacheprovider' \
  -e COVERAGE_FILE=/tmp/.coverage localhost/robinshood-validation:local
```

Separately run the wheel smoke test. It clears Python path overrides, changes to
`/tmp`, checks installed paths, verifies core, TUI and analytics isolation,
records a synthetic document, verifies its case and writes both standalone
reports using core. It also analyzes a synthetic finding, reads the new
Parquet file and starts the TUI headlessly. An import, report, readback or
isolation failure exits nonzero.

```sh
podman run --rm --pull=never --network=none --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,size=128m --cap-drop=all \
  --security-opt=no-new-privileges -e PYTHONDONTWRITEBYTECODE=1 \
  localhost/robinshood-validation:local sh /work/scripts/container-wheel-smoke.sh
```

## Recorded validation

On Fedora Silverblue with rootless Podman 6.2.1, an amd64 local build from the
working tree based on commit `012d872eb54f6ed0f555c6b6a8a011d9b674df31`
produced an image of 230,021,682 bytes (Podman reported size). The offline,
read-only behavioral run passed 322 tests with 78.94% branch coverage, and the
separate offline core and TUI wheel smoke test passed. Image size and image ID
can differ with build inputs and Podman storage; repeat the commands above for
the candidate under review. This validates Python 3.12 on Linux amd64 only;
the existing hosted matrix remains responsible for the other versions.

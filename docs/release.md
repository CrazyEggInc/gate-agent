# Release Automation

This document describes how maintainers prepare, publish, install, and verify `gate-agent` releases.

## Goals

Releases must be reproducible from a clean checkout at one git tag. Automation must fail before publishing when source validation, build, packaging, or checksum generation fails.

## Supported release assets

Each published release must include these versioned archives:

- `gate-agent-vX.Y.Z-linux-x64.tar.gz`
- `gate-agent-vX.Y.Z-linux-x64-musl.tar.gz`
- `gate-agent-vX.Y.Z-macos-arm64.tar.gz`
- `gate-agent-vX.Y.Z-sha256sums.txt`

Prerelease versions use the same shape with the prerelease suffix, for example `gate-agent-v1.2.3-beta-linux-x64.tar.gz`.

Each published stable release must also include stable latest aliases:

- `gate-agent-latest-linux-x64.tar.gz`
- `gate-agent-latest-linux-x64-musl.tar.gz`
- `gate-agent-latest-macos-arm64.tar.gz`
- `gate-agent-latest-sha256sums.txt`

Only stable releases include the latest aliases. Prereleases keep the existing stable release as GitHub's latest.

## Installer contract

Use the installer from `master` for both default and pinned installs. It selects a specific version
and checks its versioned checksum manifest against the SHA-256 recorded in the installer before
downloading the archive. The default is the last stable version approved in the installer. An
unlisted version fails closed. Older copies of the installer do not have this guarantee.

The installer must:

- run under POSIX `sh`
- support Linux x64 glibc, Linux x64 musl, and macOS ARM64, matching release assets
- select `linux-x64-musl` on Linux x64 only when musl libc is positively detected
- preserve `linux-x64` on Linux x64 glibc or unknown libc environments
- download the archive and checksum manifest for the selected release
- verify the selected archive before installing
- install to `~/.local/bin/gate-agent` by default
- add the install directory to the user's shell `PATH` when needed
- support `VERSION=X.Y.Z`, `VERSION=vX.Y.Z`, `VERSION=X.Y.Z-prerelease`, or `VERSION=vX.Y.Z-prerelease` for pinned installs
- support `GATE_AGENT_INSTALL_DIR=/path/to/bin` for alternate install directories

Stable release tags use `vX.Y.Z` and map to download paths under `releases/download/vX.Y.Z`. Prerelease tags use `vX.Y.Z-prerelease` and map to download paths under `releases/download/vX.Y.Z-prerelease`.

## Checksum contract

The versioned checksum file contains checksums for versioned archive filenames only.

Example:

```text
<sha256>  gate-agent-v1.2.3-linux-x64.tar.gz
<sha256>  gate-agent-v1.2.3-linux-x64-musl.tar.gz
<sha256>  gate-agent-v1.2.3-macos-arm64.tar.gz
```

The latest checksum file contains checksums for latest alias filenames only.

Example:

```text
<sha256>  gate-agent-latest-linux-x64.tar.gz
<sha256>  gate-agent-latest-linux-x64-musl.tar.gz
<sha256>  gate-agent-latest-macos-arm64.tar.gz
```

This keeps `sha256sum --check` and `shasum -a 256 -c` compatible without renaming files locally.

## Publisher requirements

Keep immutable releases enabled. The `gate-agent-release` environment accepts only the `master`
branch. Store the dedicated release App ID as the environment variable `RELEASE_APP_ID` and its
private key as the environment secret `RELEASE_APP_PRIVATE_KEY`. Install the App only on this
repository with Contents write. The App alone can create tags through the release publisher
ruleset. No actor may update or delete tags. Keep the default branch PR rule unchanged.

## Release workflow

1. Open a PR changing the package version in `Cargo.toml` and `Cargo.lock`. Use a new version such
   as `1.2.3` or `1.2.3-beta`. Merge it into `master` after CI passes.
2. Run `gh workflow run release.yml --ref master -f publish=false` for a dry run. Verify the three
   platform archives. A dry run never creates a tag or release.
3. Run `gh workflow run release.yml --ref master -f publish=true`. Each run checks out the exact
   master commit from its dispatch event. Confirm the commit on the run before publishing.
   Validation, packaging and checksum generation must pass before publication. A pre-existing
   tag stops the run. The publisher creates the version tag at the selected commit and supplies
   all assets to GitHub CLI in one create operation. GitHub makes the release immutable at publication.
4. Use the successful master run for that exact tag and commit. Take the SHA-256 of the versioned
   checksum manifest from its publish job summary. The job computes it before creating the tag.
   Verify the immutable release, its App author and tag commit, then check the downloaded manifest
   against that value before checking the three archives. Stop on any discrepancy or missing evidence.
5. In a follow-up PR, link the run and add its manifest SHA-256 to `release_urls` in `install.sh`.
   For a new stable default, also change the `latest` case in `normalize_version`. Leave the default
   alone for a prerelease. Test the installer from that PR with `VERSION=vX.Y.Z` and a temporary
   install directory. Verify the default after a stable update, then merge the installer PR.

## Failure and recovery

Retry a failed validation or build before a tag exists. If a tag or draft already exists, inspect it
and use a new version for a fresh attempt. Never replace a published tag, binary or manifest.
For a bad release, revert the installer default to a known good version and remove the bad version's
manifest entry in a PR. Publish the correction as a new version.

## Manual verification

```sh
set -eu
TAG=vX.Y.Z
REPO=CrazyEggInc/gate-agent
: "${APP_SLUG:?Use the configured release App slug}"
: "${RUN_SHA:?Use the successful master run commit}"
: "${MANIFEST_SHA256:?Copy the manifest SHA-256 from the successful run summary}"
gh release verify "$TAG" --repo "$REPO"
test "$(gh api "repos/$REPO/releases/tags/$TAG" --jq .author.login)" = "$APP_SLUG[bot]"
test "$(gh api "repos/$REPO/git/ref/tags/$TAG" --jq .object.sha)" = "$RUN_SHA"
verify="$(mktemp -d)"
gh release download "$TAG" --repo "$REPO" --pattern "gate-agent-$TAG-*" --dir "$verify"
(
  cd "$verify"
  check_sha256() {
    if command -v shasum >/dev/null 2>&1; then
      shasum -a 256 -c "$1"
    else
      sha256sum --check "$1"
    fi
  }
  printf '%s  %s\n' "$MANIFEST_SHA256" "gate-agent-$TAG-sha256sums.txt" | check_sha256 -
  check_sha256 "gate-agent-$TAG-sha256sums.txt"
)
```

From the installer PR after adding the verified pin, run

```sh
VERSION="$TAG" GATE_AGENT_INSTALL_DIR="$(pwd)/verify-bin" sh install.sh
./verify-bin/gate-agent version
```

## Container verification

The root Dockerfile builds the checked-out source using the locked dependencies and a pinned Rust
builder. Its runtime contains only the binary and CA certificates, runs as `nobody` by default, and
expects a readable configuration mounted at `/app/.secrets`. Run with the non-root host user's UID
and GID to read a host-owned `0600` configuration. Configure `server.bind = "0.0.0.0"` for access
through a published container port.

```sh
docker build --platform linux/amd64 -t gate-agent:local .
docker run --rm gate-agent:local version
docker run --rm --user "$(id -u):$(id -g)" -p 127.0.0.1:8787:8787 -v "$PWD/.secrets:/app/.secrets:ro" gate-agent:local
```

The `examples/docker` image remains a released-binary deployment template with AWS CLI and shell
tools for custom configuration setup. It fetches the installer from `master`. The default binary
version is 0.0.8. Build from that directory with `--build-arg VERSION=X.Y.Z` to select another
approved release after its installer PR has merged. Use `--no-cache` to refresh a cached installer.

Direct Cargo dependencies use exact version requirements; keep Cargo.toml and Cargo.lock synchronized.
The minimum supported Rust version is 1.88 because the patched `time` dependency requires it;
the development/build toolchain remains pinned to 1.94.1.

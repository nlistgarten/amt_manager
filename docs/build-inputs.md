# Reproduce a build

Use a clean checkout at the commit recorded in Actions. Download the app and its `inputs-<job>` artifact from the **same run**. Compare `build-record.json` with your checkout and tool versions before investigating an unexpected result. The record contains tool versions and lockfile hashes. It cannot guarantee byte-identical binaries across runner image updates.

| Input | Source of truth |
| --- | --- |
| Flutter and bundled Dart | [SDK setup](https://github.com/nlistgarten/amt_manager/blob/main/scripts/setup-flutter.sh) verifies the Flutter 3.50.4 tag before checking out `fd84ba6db81a704a5cc59ea539c3ecc244c930b3`. Run `flutter pub get --enforce-lockfile`. Pub verifies hosted packages against `pubspec.lock`. |
| Rust | Use Rust 1.101.0, Cargo and the target libraries for it. Both crates have separate lockfiles. Build with `--locked`. OpenH264 and bundled SQLite come from checksummed crates. |
| Native bridge | Dart and Rust use 2.13.0. The [generation check](build.md) installs cargo-expand 1.0.132 and the matching generator with locked dependencies. All clients build the reviewed, committed output. |
| Android | Zulu JDK 17.0.21+1.2, cargo-ndk 4.1.2 and NDK 28.2.13676358. See `android/settings.gradle.kts` for plugin versions and `android/gradle/wrapper/gradle-wrapper.properties` for the distribution checksum. |
| Runners | Ubuntu 24.04, Windows 2025 and macOS 26 supply Python, system compilers, SDK tools, Xcode and OS packages. Record the runner image version. A label allows patch updates. Platform package managers still fetch native plugin dependencies, so retain their logs for release review. |
| Automation | Workflows use commit IDs. The handbook verifies the mdBook archive. The input check verifies SHA-256 before installing tools on Linux x64. Review nested actions and network downloads when updating a pin. |

## Review a change

Run `bash scripts/check-inputs.sh` on a Linux x64 checkout. On other hosts install Gitleaks 8.30.1, zizmor 1.33.1 and OSV-Scanner 2.8.1, then run `bash scripts/check-inputs.sh --local`. Gitleaks scans the committed snapshot, including its own test with a generated dummy token. It does not cover old commits. Zizmor checks local workflows for low severity findings and above. OSV receives dependency identifiers and versions from the three lockfiles. The scripts require no publication credentials.

The maintainer reviews pins monthly and before tags, and checks urgent advisories when reported. Verify release sources, hashes, minimum supported OS versions and changes in permissions. Update the workflow, lockfiles, generated code and this page together as applicable. Rerun the checks and compare the build records. Escalate suspected exposures through the [private reporting procedure](https://github.com/nlistgarten/amt_manager/blob/main/SECURITY.md).

The only proposed exception covers unselected embedded logging support. Each exception in `scripts/check-advisories.py` has a package, version and advisory ID. CI verifies absence from **both** all-target Cargo trees, including development and build dependencies. Any match that becomes active, any other advisory or expiration on 29 March 2027 fails the check. Require a reviewed change with a new reason, evidence and end date to renew an exception. Never bypass the checks to publish.

On 30 December 2026 the review included [RUSTSEC-2026-0740](https://osv.dev/vulnerability/RUSTSEC-2026-0740) for `zbus 4.4.0` and [RUSTSEC-2026-0741](https://osv.dev/vulnerability/RUSTSEC-2026-0741) for `zvariant 4.2.0`. The `keyring` facade pinned the optional async Secret Service backend, which pulled those entries into the lockfile even though neither appeared in either crate’s `cargo tree --target all --locked` output, so the compiled app was never exposed. The replacement of the facade with direct `keyring-core` store wiring removed every affected version from both lockfiles; their waivers are retired with them. Repeat both graph checks on dependency changes.

## Review Rust dependencies and formatting

Run `bash scripts/check-crates.sh` on Linux x64. On other hosts, install cargo-deny 0.22.3 and use `bash scripts/check-crates.sh --local`. Both Rust lockfiles must pass the advisory and license checks in `deny.toml`. If a version was withdrawn, review its replacement and update only the affected dependency. Review the terms of new licenses before changing the list.

Run `flutter pub get --enforce-lockfile` first. On a committed branch, use `python3 -B scripts/check_format.py "$(git merge-base upstream/main HEAD)"`. CI compares the PR merge commit with its first parent. Only formatter differences that overlap added or edited lines fail the job. The binding job covers generated bridge files.

## Preview release notes

In Actions, select **Pull request quality**, then **Run workflow** on `main`. Download the `release-notes-preview` artifact and read `notes.md`. The preview uses the categories in `.github/release.yml` and expires after seven days. It creates no tag or release. The [GitHub API](https://docs.github.com/en/rest/releases/releases#generate-release-notes-content-for-a-release) requires write access to repository contents, so only the separate manual preview job requests it. That job runs without a checkout.

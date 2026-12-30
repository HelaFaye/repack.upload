# repack.upload repository code status

Last verified: 2026-12-30

## Repository role

This public repository owns policy-checked file selection, placeholder repacking, local staging, encryption and temporary-transfer lifecycle. It is not an archive parser or a benchmark engine. Archive-aware mapping and rewriting belong in explicit consumers such as vicerpf.

## Default-branch implementation

The protected encrypted CI payload broker bootstrap was merged in PR #1 at commit `b023b32d38d9cd93074a4ef52b7dce9516917e7b`. The post-merge unit/security workflow [#52072085342](https://github.com/HelaFaye/repack.upload/actions/runs/52072085342) passed.

The code includes the bundle and file-encryption primitives, GitHub OIDC validation, loopback broker API, sealed control envelopes, Magic Wormhole sender/receiver integration, relay-only Transit policy, and a protected workflow scaffold. Encryption is applied before transfer; the broker uses a local authorization registry and exact workflow-revision allowlist.

## OpenEra/SixEra integration

[PR #2](https://github.com/HelaFaye/repack.upload/pull/2) was merged into `main` on 2026-12-30 as [`790f57b5fc319ac6388df226ff86601eadff3e9f`](https://github.com/HelaFaye/repack.upload/commit/790f57b5fc319ac6388df226ff86601eadff3e9f).

- Exact PR head: `e74302555f7665d6aed865bc98a403b2f1fafa7e`.
- Exact-head CI: [run #52072951633](https://github.com/HelaFaye/repack.upload/actions/runs/52072951633), successful; the unit/security suite reported 78 passed.
- OIDC permission is scoped to the protected `receive-payload` job, rather than the whole workflow.
- README, CI payload contract and local broker operations docs now state the OpenEra/SixEra fixture-delivery boundary. The consumer repositories retain their own source review, data policy, correctness and performance gates. SixEra's prohibition on title-derived content in hosted CI remains controlling.

Post-merge `main` CI run [#52723890722](https://github.com/HelaFaye/repack.upload/actions/runs/52723890722) completed successfully; its unit/security job reported **78 passed**. This status-document update was committed as `ea9aca98a5590a463867e2c571a247c20775f064`; its workflow run [#52723953678](https://github.com/HelaFaye/repack.upload/actions/runs/52723953678) also completed successfully.

## Deployment and security status

**No live broker-to-hosted-runner transfer is claimed.** The following deployment work remains local/operator-side:

- Create and protect the `payload-access` GitHub Environment with required reviewers and branch restrictions.
- Generate and retain the local broker control private key and private payload registry outside the public checkout.
- Obtain the actual protected workflow SHA from a safe main-branch dispatch and add that exact SHA to the local broker allowlist.
- Configure and verify the HTTPS reverse tunnel and matching approved Magic Wormhole mailbox/Transit relays on both peers.
- Run read-only preflight; only after all gates pass, perform an explicitly authorized harmless first transfer and reliability tests (expiry, cancellation, interruption, restart and cleanup).

The Environment, key, registry, workflow SHA allowlist, tunnel, relays and payload approvals have not been confirmed configured. Do not infer any of them from repository CI. No payload is approved by this documentation. Non-synthetic fixtures are possible only with explicit authorization for the exact data class, purpose, source, destination, workflow identity and retention. SixEra's separate prohibition on title-derived data in hosted CI remains controlling for SixEra.

## Security review follow-up — Windows path policy

A source review after PR #2 identified a **Windows reparse-point coverage gap**; no source-code change has been made for it yet.

- `src/repack_upload/bundle.py::_source_fd` uses `lstat`/`S_ISLNK` in its fallback path for platforms without POSIX `dir_fd` and `O_NOFOLLOW` support. It does not inspect `st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT` for each path component.
- `src/repack_upload/preflight.py`'s path-component helper and directory/file checks likewise test symbolic-link mode but not the Windows reparse-point attribute.
- `src/repack_upload/wormhole_transfer.py::_prepare_output_directory` checks the destination directory's symlink mode, but not reparse-point ancestors.
- `.github/workflows/tests.yml` currently runs only on `ubuntu-latest`; the Windows junction/reparse path is not exercised by CI.

Python 3.11's `os.stat_result` exposes `st_file_attributes` and `st_reparse_tag` on Windows; the `FILE_ATTRIBUTE_REPARSE_POINT` bit is `0x0400`. Therefore a junction/reparse-point entry may be a directory entry without satisfying `S_ISLNK`, so the current checks do not meet the repository's documented requirement to reject reparse points. See the [Python 3.11 `os` documentation](https://docs.python.org/3.11/library/os.html).

**Required before claiming Windows path-policy support:** centralize link/reparse detection; apply it to every existing component of source, config, registry, key, staging and receiver paths; add real junction tests on Windows; and run the unit/security suite on a Windows runner. Until that is completed and CI passes, do not run the source broker or receive restricted payloads on a Windows filesystem. Linux-only local use remains subject to all other deployment and authorization gates above; no live transfer has been tested.

## Measurement boundary

repack.upload delivers approved fixtures; it does not measure correctness, benchmark candidate implementations, compare performance, or select a winner. The OpenEra/SixEra experiment pipeline must own those responsibilities.

## Next sequence

1. Complete the Windows reparse-point hardening and add passing Windows CI before claiming Windows path-policy support.
2. On the trusted Linux source machine, install the reviewed `main` revision and run `repack-upload preflight --config /secure/path/broker-config.json`; optionally validate one registered payload only after its exact authorization is documented. Preflight does not start services, read payload contents, hash source bytes, or transfer data.
3. Before any receiver dispatch, configure and verify the `payload-access` Environment, workflow SHA allowlist, private local key/registry, tunnel and identical approved relays. Keep the broker URL unset and all payload registrations unapproved until those gates are satisfied.
4. Perform the harmless, explicitly authorized two-peer first transfer and record all acceptance checks; then test expiry, cancellation, interruption, restart recovery and best-effort cleanup.
5. Keep real payloads, keys, registries, tokens and sensitive profiles out of the public repository, logs, caches and artifacts.

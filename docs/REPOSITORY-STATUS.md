# repack.upload repository code status

Last verified: 2027-01-02

## Repository role

This public repository owns policy-checked file selection, placeholder repacking, local staging, encryption and temporary-transfer lifecycle. It is not an archive parser or a benchmark engine. Archive-aware mapping and rewriting belong in explicit consumers such as vicerpf.

## Default-branch implementation

The protected encrypted CI payload broker bootstrap was merged in PR #1 at commit `b023b32d38d9cd93074a4ef52b7dce9516917e7b`. The post-merge unit/security workflow [#52072085342](https://github.com/HelaFaye/repack.upload/actions/runs/52072085342) passed.

The code includes the bundle and file-encryption primitives, GitHub OIDC validation, loopback broker API, sealed control envelopes, Magic Wormhole sender/receiver integration, relay-only Transit policy, and a protected workflow scaffold. Encryption is applied before transfer; the broker uses a local authorization registry and exact workflow-revision allowlist.

## VIctory/OpenEra/SixEra integration

[PR #2](https://github.com/HelaFaye/repack.upload/pull/2) was merged into `main` on 2026-12-30 as [`790f57b5fc319ac6388df226ff86601eadff3e9f`](https://github.com/HelaFaye/repack.upload/commit/790f57b5fc319ac6388df226ff86601eadff3e9f).

- Exact PR head: `e74302555f7665d6aed865bc98a403b2f1fafa7e`.
- Exact-head CI: [run #52072951633](https://github.com/HelaFaye/repack.upload/actions/runs/52072951633), successful; the unit/security suite reported 78 passed.
- OIDC permission is scoped to the protected `receive-payload` job, rather than the whole workflow.
- README, CI payload contract and local broker operations docs now define the shared VIctory/SixEra/OpenEra real-data test-delivery objective. Each consumer repository must explicitly authorize its own protected real-data test path; source review, clean-room/provenance, correctness and performance gates remain independent.

Post-merge `main` CI run [#52723890722](https://github.com/HelaFaye/repack.upload/actions/runs/52723890722) completed successfully; its unit/security job reported **78 passed**. This status-document update was committed as `ea9aca98a5590a463867e2c571a247c20775f064`; its workflow run [#52723953678](https://github.com/HelaFaye/repack.upload/actions/runs/52723953678) also completed successfully.

## Deployment and security status

**No live broker-to-hosted-runner transfer is claimed.** The following deployment work remains local/operator-side:

- Create and protect the `payload-access` GitHub Environment with required reviewers and branch restrictions.
- Generate and retain the local broker control private key and private payload registry outside the public checkout.
- Obtain the actual protected workflow SHA from a safe main-branch dispatch and add that exact SHA to the local broker allowlist.
- Configure and verify the HTTPS reverse tunnel and matching approved Magic Wormhole mailbox/Transit relays on both peers.
- Run read-only preflight; only after all gates pass, perform an explicitly authorized harmless first transfer and reliability tests (expiry, cancellation, interruption, restart and cleanup).

The Environment, key, registry, workflow SHA allowlist, tunnel, relays and payload approvals are not confirmed configured from the available repository and CI evidence. Do not infer any of them from repository CI. No payload is approved by this documentation. Non-synthetic fixtures are possible only with explicit authorization for the exact data class, purpose, source, destination, workflow identity, decryption path and retention. Consumer-specific policy amendments remain required before real-title data may be used in hosted CI.

## Security review follow-up — Windows path policy

**Fixed in PR #3**, merged on 2026-12-30 as
[`3c56e7cce7e011a21c93c6d2f056ff032da11959`](https://github.com/HelaFaye/repack.upload/commit/3c56e7cce7e011a21c93c6d2f056ff032da11959).

- Added `src/repack_upload/path_policy.py` with centralized detection of POSIX symlinks
  and Windows `FILE_ATTRIBUTE_REPARSE_POINT` (`st_file_attributes & 0x0400`).
- Applied the guard to bundle source paths and destinations, preflight, broker config,
  private key and registry loading, broker state/staging, encrypted payload input/output,
  and receiver output directories. Rechecks are made around directory creation and file
  opening to reduce path-swap/TOCTOU exposure.
- Added synthetic attribute tests and Windows-only tests that create actual directory
  junctions at the source root and inside an approved source root.
- Changed `.github/workflows/tests.yml` to run the unit/security suite on both
  `ubuntu-latest` and `windows-latest`.

**Exact-head validation on PR head**
`2e559931fea9950349d39e3c20511973d75591cd`:

- Push run [#52727502447](https://github.com/HelaFaye/repack.upload/actions/runs/52727502447):
  Ubuntu **83 passed, 2 skipped** (the two Windows-only junction tests); Windows
  **85 passed**, with no skipped tests. Both actual junction integration tests ran.
- Pull-request run
  [#52727510673](https://github.com/HelaFaye/repack.upload/actions/runs/52727510673):
  same Ubuntu and Windows results.

**Windows ACL limitation remains.** This change detects reparse points on Windows; it does
not implement Windows ACL equivalents for the POSIX `0600/0700` private-file and directory
modes. Keep the local source broker on a trusted POSIX host (Linux/macOS) until a separate
ACL implementation and tests exist. Windows CI currently validates the path policy, not
a Windows-hosted broker deployment.

## Current mainline CI and receiver-workflow check

The current `main` head is
[`e5346a3ae25d1c78530e44d8c0642a1e12213e26`](https://github.com/HelaFaye/repack.upload/commit/e5346a3ae25d1c78530e44d8c0642a1e12213e26),
merged on 2027-01-02. Its post-merge push-triggered unit/security run
[#53269964767](https://github.com/HelaFaye/repack.upload/actions/runs/53269964767)
completed successfully on both `ubuntu-latest` and `windows-latest`.

No `workflow_dispatch` run is recorded for this `main` head. The protected payload
workflow is manual-only, so the green unit/security matrix does not prove that the receiver
workflow, local broker, protected Environment, OIDC policy, tunnel, relay pairing or
transfer path has been exercised. **No live transfer has been run.**

## Measurement boundary

repack.upload delivers approved fixtures; it does not measure correctness, benchmark candidate implementations, compare performance, or select a winner. The OpenEra/SixEra experiment pipeline must own those responsibilities.

## Next sequence

1. **Windows reparse-point hardening is complete.** PR #3 is merged and exact-head CI passed on Windows and Ubuntu. Do not treat this path-policy validation as Windows broker-deployment support; the Windows ACL limitation above remains.
2. On the trusted Linux source machine, install the reviewed `main` revision and run `repack-upload preflight --config /secure/path/broker-config.json`; optionally validate one registered payload only after its exact authorization is documented. Preflight does not start services, read payload contents, hash source bytes, or transfer data.
3. Before any receiver dispatch, configure and verify the `payload-access` Environment, workflow SHA allowlist, private local key/registry, tunnel and identical approved relays. Keep the broker URL unset and all payload registrations unapproved until those gates are satisfied.
4. After the gates pass, use a small, explicitly authorized harmless payload for the two-peer first transfer and record every acceptance check. Do not treat successful transfer as fixture correctness or permission to use the payload for another purpose.
5. Then test code and transfer expiry, cancellation, receiver disappearance, interruption, replay rejection, restart recovery, retry with a new workflow attempt/code, and best-effort cleanup.
6. Keep plaintext real payloads, keys, registries, tokens and raw sensitive profiles out of the public repository, logs, caches and artifacts. Encrypted ciphertext may be retained only under the approved separate-key, metadata-minimization and expiry rules; the current broker workflow has no artifact/cache persistence adapter.

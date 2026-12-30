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

Post-merge `main` CI run [#52723890722](https://github.com/HelaFaye/repack.upload/actions/runs/52723890722) was queued when this status was updated; its result must be checked before treating post-merge CI as complete.

## Deployment and security status

**No live broker-to-hosted-runner transfer is claimed.** The following deployment work remains local/operator-side:

- Create and protect the `payload-access` GitHub Environment with required reviewers and branch restrictions.
- Generate and retain the local broker control private key and private payload registry outside the public checkout.
- Obtain the actual protected workflow SHA from a safe main-branch dispatch and add that exact SHA to the local broker allowlist.
- Configure and verify the HTTPS reverse tunnel and matching approved Magic Wormhole mailbox/Transit relays on both peers.
- Run read-only preflight; only after all gates pass, perform an explicitly authorized harmless first transfer and reliability tests (expiry, cancellation, interruption, restart and cleanup).

The Environment, key, registry, workflow SHA allowlist, tunnel, relays and payload approvals have not been confirmed configured. Do not infer any of them from repository CI. No payload is approved by this documentation. Non-synthetic fixtures are possible only with explicit authorization for the exact data class, purpose, source, destination, workflow identity and retention. SixEra's separate prohibition on title-derived data in hosted CI remains controlling for SixEra.

## Measurement boundary

repack.upload delivers approved fixtures; it does not measure correctness, benchmark candidate implementations, compare performance, or select a winner. The OpenEra/SixEra experiment pipeline must own those responsibilities.

## Next sequence

1. Verify post-merge `main` CI run #52723890722.
2. On the trusted source machine, install the reviewed `main` revision and run `repack-upload preflight --config /secure/path/broker-config.json`; optionally validate one payload registration only after its exact authorization is documented. Preflight does not start services, read payload contents, hash source bytes, or transfer data.
3. Before any receiver dispatch, configure and verify the `payload-access` Environment, workflow SHA allowlist, private local key/registry, tunnel and identical approved relays. Keep the broker URL unset and all payload registrations unapproved until those gates are satisfied.
4. Perform the harmless, explicitly authorized two-peer first transfer and record all acceptance checks; then test expiry, cancellation, interruption, restart recovery and best-effort cleanup.
5. Keep real payloads, keys, registries, tokens and sensitive profiles out of the public repository, logs, caches and artifacts.

# repack.upload repository code status

Last verified: 2026-12-27

## Repository role

This public repository owns policy-checked file selection, placeholder repacking, local staging, encryption and temporary-transfer lifecycle. It is not an archive parser or a benchmark engine. Archive-aware mapping and rewriting belong in explicit consumers such as vicerpf.

## Default-branch implementation

The protected encrypted CI payload broker bootstrap was merged in PR #1 at commit `b023b32d38d9cd93074a4ef52b7dce9516917e7b`. The post-merge unit/security workflow [#52072085342](https://github.com/HelaFaye/repack.upload/actions/runs/52072085342) passed.

The code includes the bundle and file-encryption primitives, GitHub OIDC validation, loopback broker API, sealed control envelopes, Magic Wormhole sender/receiver integration, relay-only Transit policy, and a protected workflow scaffold. Encryption is applied before transfer; the broker uses a local authorization registry and exact workflow-revision allowlist.

## Open integration PR

[PR #2](https://github.com/HelaFaye/repack.upload/pull/2) is an open draft. Its exact head `e74302555f7665d6aed865bc98a403b2f1fafa7e` passed [CI run #52072951633](https://github.com/HelaFaye/repack.upload/actions/runs/52072951633). It narrows OIDC permission to the protected receiver job and documents the consumer boundary for OpenEra/SixEra. It has not merged into `main`.

## Deployment and security status

**No live broker-to-hosted-runner transfer is claimed.** The following deployment work remains external/manual:

- Create and protect the `payload-access` GitHub Environment with reviewer and branch restrictions.
- Generate and retain the local broker control private key and private payload registry.
- Configure the exact protected workflow SHA allowlist in the local broker.
- Configure the HTTPS reverse tunnel and the same approved Magic Wormhole mailbox/Transit relay endpoints on both peers.
- Run preflight, then perform an explicitly authorized harmless first transfer and reliability tests (expiry, cancellation, interruption, restart and cleanup).

No payload is approved by this documentation. Non-synthetic fixtures are possible only with explicit authorization for the exact data class, purpose, source, destination, workflow identity and retention. SixEra's separate prohibition on title-derived data in hosted CI remains controlling for SixEra.

## Measurement boundary

repack.upload delivers approved fixtures; it does not measure correctness, benchmark candidate implementations, compare performance, or select a winner. The OpenEra/SixEra experiment pipeline must own those responsibilities.

## Next sequence

1. Review and merge PR #2 after normal exact-head review.
2. Complete local protected-environment and broker deployment preparation.
3. Run preflight and an explicitly authorized harmless end-to-end transfer.
4. Exercise cancellation, timeout, expiry, interrupted transfer, restart recovery and best-effort cleanup.
5. Keep real payloads, keys, registries, tokens and sensitive profiles out of the public repository, logs, caches and artifacts.

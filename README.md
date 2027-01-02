# repack.upload

Policy-checked file selection, placeholder repacking, local staging, and temporary-transfer tooling.

## Repository guidance

See [current repository code status](docs/REPOSITORY-STATUS.md) for the verified mainline implementation, open integration work, CI state, and live-deployment gaps.

Read [AGENTS.md](AGENTS.md) before changing code or policy. The default posture is deny-by-default: encryption does not grant permission to transfer proprietary or otherwise restricted data.

## Access profiles

The current OpenEra and SixEra telemetry feature branches emit a versioned `access.json` sidecar using [the v1 access-profile contract](docs/ACCESS-PROFILE-FORMAT.md). It exports every stored range, preserves exact/source-span/address-only precision, records dropped-event metadata, and redacts raw process addresses.

The companion `access.txt` is a human-readable local report capped at 128 request-ranked ranges. It reports shown/total/omitted counts but remains incomplete above 128 and can contain raw process addresses. Keep both report files local by default: JSON still exposes title-relative paths, offsets, access frequencies, and timing patterns.

This repository currently defines policy and the interchange contract only. Draft [vicerpf PR #6](https://github.com/HelaFaye/vicerpf/pull/6) adds a read-only `vicerpf profile inspect` validator on its feature branch; it is not yet merged into vicerpf main or part of a release. The follow-on draft [vicerpf PR #7](https://github.com/HelaFaye/vicerpf/pull/7) hardens range arithmetic and counter validation. Neither PR imports profiles into this repository, opens archives, maps ranges to entries, performs automatic warm-up, or creates a profile-guided repack.

## Scope boundary

This repository owns policy checks and transfer staging. Archive parsing, source-offset-to-entry mapping, and archive rewriting belong in an explicit integration with [vicerpf](https://github.com/HelaFaye/vicerpf), not a second archive implementation here.

## VIctory, OpenEra and SixEra test integration

`repack.upload` is shared policy-checked input delivery for VIctory, SixEra, and OpenEra testing against user-authorized real game data, without openly distributing plaintext assets. Portwatch VI is a reference-discovery input; OpenEra and SixEra retain their own port provenance, source review, build/test logic, compatibility decisions, and acceptance gates. OpenEra's original `CONTRIBUTING.md` remains binding, while SixEra can host broader experiments and comparisons.

The local broker delivers only narrowly registered and explicitly authorized test payloads to protected CI. It does not select upstream code, validate port correctness, run the consuming projects' test matrices, or make a successful transfer equivalent to a passing test. See [the OpenEra/SixEra fixture integration contract](docs/CI-TEST-PAYLOADS.md#openera-and-sixera-test-infrastructure-role).

## CI test-payload delivery

The preferred protected CI path runs a **local broker** on the machine that holds approved payload files. CI requests a payload ID using GitHub Actions OIDC; the broker checks its local authorization registry and exact workflow revision allowlist, builds and file-encrypts a bundle, then transfers it through Magic Wormhole. OIDC tokens and complete broker responses—including the one-time code and transfer metadata—are sealed to the other peer's ephemeral public key, so the HTTPS tunnel provider sees only encrypted control messages. The data plane carries only ciphertext, with a second transport-encryption layer from Wormhole Transit. This adapter deliberately uses only the locally configured Transit relay: direct peer-supplied TCP hints are rejected so the runner cannot direct the local broker to arbitrary network addresses.

The implementation includes the bundle/crypto primitives, OIDC validation, loopback broker API, sealed-box control envelopes, Wormhole sender/receiver, and a protected workflow template. A local end-to-end setup still needs a broker key, a private payload registry, protected GitHub Environment and repository variables, and an HTTPS tunnel. See [the CI test-payload contract](docs/CI-TEST-PAYLOADS.md).


## Local broker preparation

Run the read-only deployment check before starting the broker:

```bash
repack-upload preflight --config /secure/path/broker-config.json
```

Use `--payload-id ID` to inspect a specific approved registration and `--check-tunnel` only after the tunnel is running. Preflight does not start services, read payload contents, compute source hashes, or transfer data. See [the local broker operations runbook](docs/LOCAL-BROKER-OPERATIONS.md).

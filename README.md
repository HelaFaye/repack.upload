# repack.upload

Policy-checked file selection, placeholder repacking, local staging, and temporary-transfer tooling.

## Repository guidance

Read [AGENTS.md](AGENTS.md) before changing code or policy. The default posture is deny-by-default: encryption does not grant permission to transfer proprietary or otherwise restricted data.

## Access profiles

The current OpenEra and SixEra telemetry feature branches emit a versioned `access.json` sidecar using [the v1 access-profile contract](docs/ACCESS-PROFILE-FORMAT.md). It exports every stored range, preserves exact/source-span/address-only precision, records dropped-event metadata, and redacts raw process addresses.

The companion `access.txt` is a human-readable local report capped at 128 request-ranked ranges. It reports shown/total/omitted counts but remains incomplete above 128 and can contain raw process addresses. Keep both report files local by default: JSON still exposes title-relative paths, offsets, access frequencies, and timing patterns.

This repository currently defines policy and the interchange contract only. Draft [vicerpf PR #6](https://github.com/HelaFaye/vicerpf/pull/6) adds a read-only `vicerpf profile inspect` validator on its feature branch; it is not yet merged into vicerpf main or part of a release. The follow-on draft [vicerpf PR #7](https://github.com/HelaFaye/vicerpf/pull/7) hardens range arithmetic and counter validation. Neither PR imports profiles into this repository, opens archives, maps ranges to entries, performs automatic warm-up, or creates a profile-guided repack.

## Scope boundary

This repository owns policy checks and transfer staging. Archive parsing, source-offset-to-entry mapping, and archive rewriting belong in an explicit integration with [vicerpf](https://github.com/HelaFaye/vicerpf), not a second archive implementation here.

## CI test-payload delivery

The default CI suite uses synthetic fixtures. An opt-in protected integration suite may use non-synthetic payloads only when the exact content class and transfer are authorized. The preferred CI data plane is Magic Wormhole: CI runners and an enrolled source agent establish a one-time, code-based session and transfer payloads over end-to-end encrypted Transit. This is not an HTTP download URL; unattended use requires a small authenticated control plane to deliver the short-lived code. See [the CI test-payload contract](docs/CI-TEST-PAYLOADS.md). See [the CI test-payload contract](docs/CI-TEST-PAYLOADS.md). This is currently a design contract; no broker, storage adapter, or decryption client is implemented yet.

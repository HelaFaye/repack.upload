# repack.upload

Policy-checked file selection, placeholder repacking, local staging, and temporary-transfer tooling.

## Repository guidance

Read [AGENTS.md](AGENTS.md) before changing code or policy. The default posture is deny-by-default: encryption does not grant permission to transfer proprietary or otherwise restricted data.

## Access profiles

The current OpenEra and SixEra telemetry feature branches emit a versioned `access.json` sidecar using [the v1 access-profile contract](docs/ACCESS-PROFILE-FORMAT.md). It exports every stored range, preserves exact/source-span/address-only precision, records dropped-event metadata, and redacts raw process addresses.

The companion `access.txt` is a human-readable local report capped at 128 request-ranked ranges. It reports shown/total/omitted counts but remains incomplete above 128 and can contain raw process addresses. Keep both report files local by default: JSON still exposes title-relative paths, offsets, access frequencies, and timing patterns.

This repository currently defines policy and the interchange contract only. There is no profile importer, vicerpf profile command, automatic warm-up, or profile-guided repack yet.

## Scope boundary

This repository owns policy checks and transfer staging. Archive parsing, source-offset-to-entry mapping, and archive rewriting belong in an explicit integration with [vicerpf](https://github.com/HelaFaye/vicerpf), not a second archive implementation here.

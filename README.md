# repack.upload

Policy-checked file selection, placeholder repacking, local staging, and temporary-transfer tooling.

## Repository guidance

Read [AGENTS.md](AGENTS.md) before changing code or policy. The default posture is deny-by-default: encryption does not grant permission to transfer proprietary or otherwise restricted data.

## Access profiles

The draft [access-profile interchange contract](docs/ACCESS-PROFILE-FORMAT.md) defines a versioned, privacy-aware path from runtime access statistics to profile inspection and eventual profile-guided planning. It is a design contract only; there is no importer or vicerpf profile command yet.

The current OpenEra `access.txt` is not a complete interchange source: it is human-readable, prints at most 128 range rows (with shown/total/omitted counts on the current OpenEra feature branch), and can contain raw process addresses for unattributed memory reads. Keep real reports local. Do not feed this report to an automatic repacker or upload flow.

## Scope boundary

This repository owns policy checks and transfer staging. Archive parsing, source-offset-to-entry mapping, and archive rewriting belong in an explicit integration with [vicerpf](https://github.com/HelaFaye/vicerpf), not a second archive implementation here.

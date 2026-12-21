# Access-profile interchange format

**Status:** version 1 is emitted as `access.json` by the current OpenEra and SixEra telemetry feature branches. This document defines the emitted contract. No importer, vicerpf command, automatic warm-up, or profile-guided archive rewrite is implemented yet.

## Purpose and boundary

The profile preserves repeated DirectStorage file-source and explicit memory-source operations, source-offset buckets, memory provenance precision, and collector coverage. It is a measurement artifact, not an asset manifest, payload format, replay trace, CPU/GPU profiler, or permission to transfer game data.

The runtime also writes `access.txt` for local human inspection. That text view shows no more than 128 ranges and may include raw process virtual addresses for `address_only` observations. Do not use it as an interchange input. `access.json` exports every range in the recorded snapshot and redacts raw process addresses.

## Version 1 example

The `producer.name` value is `OpenEra` or `SixEra`, according to the build; this example uses OpenEra. All values below are synthetic. This sample illustrates the exact/source-span/address-only record shapes; actual reports omit range kinds that did not occur.

```json
{
  "format": "repack.upload/access-profile",
  "format_version": 1,
  "producer": {
    "name": "OpenEra",
    "revision": null,
    "instrumentation": "directstorage-source-v1"
  },
  "run": {
    "started_at": null,
    "ended_at": null,
    "game_build": null,
    "workload_id": null,
    "cache_state": "unknown",
    "storage": {
      "medium": "unknown",
      "device": null,
      "filesystem": null
    },
    "host": {
      "os": "Windows",
      "architecture": "x86_64"
    }
  },
  "coverage": {
    "event_sources": [
      "directstorage_file_source",
      "directstorage_explicit_memory_source"
    ],
    "cpu_loads": "not_observed",
    "gpu_shader_loads": "not_observed",
    "ordinary_file_io": "not_observed",
    "sampling": "unsampled",
    "ranges_complete": true,
    "range_count": 3,
    "omitted_range_count": 0,
    "dropped_event_count": 0,
    "duration_semantics": "source_operation_time_inclusive_per_touched_bucket"
  },
  "sources": [
    {
      "source_id": "s0",
      "path": "data.rpf",
      "path_scope": "title_relative",
      "size_bytes": null,
      "sha256": null
    }
  ],
  "ranges": [
    {
      "source_id": "s0",
      "precision": "exact",
      "offset_bytes": 65536,
      "bin_size_bytes": 65536,
      "file_requests": 3,
      "file_bytes": 98304,
      "memory_requests": 2,
      "memory_bytes": 65536,
      "duration_ns": 1200000
    },
    {
      "source_id": "s0",
      "precision": "source_span",
      "offset_bytes": 262144,
      "extent_bytes": 32768,
      "file_requests": 0,
      "file_bytes": 0,
      "memory_requests": 1,
      "memory_bytes": 8192,
      "duration_ns": 140000
    },
    {
      "source_id": null,
      "precision": "address_only",
      "offset_bytes": null,
      "extent_bytes": 4096,
      "file_requests": 0,
      "file_bytes": 0,
      "memory_requests": 1,
      "memory_bytes": 4096,
      "duration_ns": 9000
    }
  ],
  "totals": {
    "file_requests": 3,
    "file_bytes": 98304,
    "memory_requests": 4,
    "memory_bytes": 77824,
    "unattributed_memory_requests": 1,
    "dropped_event_count": 0
  }
}
```

The producer intentionally writes unknown run/build/storage fields and source file sizes/hashes as `null`; it does not infer values from paths or file names. The source revision is also null until a reproducible build revision is embedded.

## Envelope and field semantics

- `format` and `format_version` identify the schema. A consumer must reject unknown format names or unsupported major versions rather than guess.
- `producer.instrumentation` identifies the collection surface. The current value describes DirectStorage source instrumentation, not arbitrary memory or storage activity.
- `run` contains context that is measured or declared by the producer. The current exporter does not capture timestamps, title build, workload, cache state, or storage-device details and therefore uses null/unknown values. The host fields describe the 64-bit Windows runtime.
- `coverage.event_sources` lists the only two observed operation classes: file-backed DirectStorage source operations and explicit DirectStorage memory-source operations. `cpu_loads`, `gpu_shader_loads`, and `ordinary_file_io` remain `not_observed`.
- `sampling: "unsampled"` means the declared shim event sources are instrumented without intentional sampling. It does not claim every process read or every CPU/GPU memory operation is observed.
- `range_count` is the number of records in `ranges`. The JSON exporter includes all stored ranges, so `omitted_range_count` is currently zero. It is distinct from collector failures.
- `dropped_event_count` counts caught collection or provenance-update failures. `ranges_complete` is false if this count is nonzero. A consumer must not treat such a profile as complete for layout optimization.
- `sources` gives a per-report source ID and a normalized UTF-8 title-relative path when available. `path_scope` is `title_relative`, `outside_title`, or `unknown`. For `outside_title` and `unknown`, `path` is null; host absolute paths are never serialized. `size_bytes` and `sha256` are currently null, so the exporter does not establish a source-file fingerprint.
- Source IDs are opaque and scoped to one profile. A consumer must resolve and verify each source against the selected local package root. Do not match only by basename; missing fingerprints require an independent identity check before offset mapping.

## Range precision and counters

### `exact`

- `offset_bytes` is the base of a 64 KiB source-file bucket; `bin_size_bytes` is 65536.
- `file_bytes` and `memory_bytes` are observed bytes attributed to that bucket.
- `file_requests` and `memory_requests` count requests intersecting that bucket. A request spanning two buckets contributes once to each bucket's request count.
- Exactness describes one-to-one source provenance, not byte-by-byte cache or CPU/GPU access observation.

### `source_span`

- `offset_bytes` is the known source-span start and `extent_bytes` is the full source extent.
- This is approximate provenance for transformed/decompressed data. It is not a one-to-one byte mapping and must not be expanded into inferred exact buckets.

### `address_only`

- `source_id` and `offset_bytes` are null; `extent_bytes` describes the observed memory range.
- The raw process virtual address is never serialized in JSON.
- These rows cannot map to archive entries and must not affect file-layout priorities.

### Counters and durations

- `file_requests` and `file_bytes` describe file-backed DirectStorage operations; `memory_requests` and `memory_bytes` describe explicit DirectStorage memory-source operations.
- `totals` are run-level counts and bytes, not the sum of bucket-level counters. A single file request can touch more than one exact 64 KiB bucket, so summed `file_requests` can exceed the run total while `file_bytes` partition the successful file-source bytes.
- Exact memory-provenance ranges attribute observed bytes to their exact source buckets. The sum of `memory_bytes` across exact-precision ranges is a subset of, and cannot exceed, run-level `totals.memory_bytes`. Approximate `source_span` and `address_only` records preserve one full extent, but their counters include every touched 64 KiB bucket folded into that record. Their `memory_requests`, `memory_bytes`, and `duration_ns` can therefore exceed the run-level memory totals. Do not compare or sum those fields as unique operations/bytes/time. `unattributed_memory_requests` in `totals` remains the run-level count; the address-only range request counter may be greater when its extent crosses buckets.
- `duration_ns` is measured source-read/copy time inside the DirectStorage worker. The full operation duration is attributed to every touched bucket; do not sum per-range durations to estimate total wall time, device service time, queue latency, or end-to-end request latency.

## Privacy and transfer policy

Profiles are local-only by default. Even with raw process addresses removed, JSON can disclose title-relative paths, exact offsets, access frequencies, and timing patterns. The text report can expose raw process addresses and must not be shared.

A profile intended for transfer requires a separate policy decision and sanitization step. Remove identifying paths and workload/build metadata unless expressly approved; never include raw host paths, process addresses, tokens, keys, signed URLs, game files, archives, assets, executables, memory dumps, or decrypted payloads. Encryption is a confidentiality control, not authorization to transfer restricted data. Sanitized aggregates and local mapping profiles must be treated as separate artifacts.

## Mapping to vicerpf

A future importer must first verify source identity against the local package root. Because the current exporter has null file size and SHA-256, matching a profile source ID to a local archive path alone is insufficient proof of identity.

A future optional, host-local identity sidecar is under consideration for Windows captures. It could be collected once when the DirectStorage file source is opened—not in the per-read hot path—from the actual file handle: `FILE_ID_INFO.VolumeSerialNumber` plus its 128-bit `FileId`, corroborated by file size, creation time and last-write time. The volume-serial/file-ID pair can identify the same file object on one computer ([Microsoft Learn: `FILE_ID_INFO`](https://learn.microsoft.com/windows/win32/api/winbase/ns-winbase-file_id_info)); the older file-index form is file-system-specific and may be reused or change ([Microsoft Learn: `BY_HANDLE_FILE_INFORMATION`](https://learn.microsoft.com/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information)). Treat an unsupported/all-zero file ID, failed metadata query, or conflicting values for repeated opens of one logical source as unavailable/ambiguous.

This record is only a same-computer **file-object continuity hint**, not a content hash, not a portable identity, and not by itself enough to authorize byte-offset mapping or optimization: a file can be modified in place without changing its file ID. A future local-only sidecar should keep the volume serial, 128-bit ID and timestamps separate from the normal `access.json` profile, keyed by its `source_id`, and must not be uploaded or published by default. A mapping consumer may use it to reject a different local file object, but must still require a verified content fingerprint (for example, size plus SHA-256 measured against the captured source bytes) before claiming content equivalence. This extension is not part of v1, the current runtime exporter, or vicerpf PRs #6/#7.

For exact ranges, map the half-open interval `[offset_bytes, offset_bytes + bin_size_bytes)` to stored archive entry extents and chunk descriptors. A range may intersect multiple entries/chunks; preserve all intersections and byte counts. Do not attribute a full bucket to one entry when it crosses a boundary. Keep headers, TOC, padding, nested archives, entry payload, and compressed chunks distinct.

For `source_span`, preserve the full approximate source extent and map only where the relationship is defensible. Ignore `address_only` for archive mapping.

## Future consumers and staged vicerpf integration

### Stage 1: read-only profile inspection

The current `vicerpf profile inspect` implementation (the separate draft vicerpf PR #6) validates the sidecar without opening a game folder or archive. It reports the format/version, declared coverage, dropped-event completeness, provenance precision, source-path scope, source-fingerprint quality, run-level totals, and explicit mapping blockers. It does **not** resolve archive entries, calculate range-to-entry intersections, or generate a repack/prefetch plan.

This is intentionally the first gate. A structurally valid profile is not necessarily complete, and a title-relative path is not proof that the selected local file is the same file observed during capture.

### Stage 2: separate, read-only source and entry mapping

A later mapping operation must require an explicitly supplied local package root and must independently verify each selected source against producer-recorded **content identity** before using its offsets. It must canonicalize paths beneath the selected root, reject traversal and symlink/reparse escapes, and never accept a basename-only match. The current OpenEra/SixEra exporter writes `size_bytes` and `sha256` as null, so current profiles **cannot pass this content-identity gate**. A host-local file ID can help reject a different file object, but cannot substitute for a captured content fingerprint. Mapping remains blocked until the producer records a trustworthy content fingerprint or another documented proof that the candidate bytes are identical to the bytes observed during capture.

After source identity is established, the mapping report may resolve exact source intervals to verified archive storage extents and chunk descriptors. It must preserve every intersection, including ranges that cross entry/chunk boundaries, and distinguish headers, tables, padding, nested archives and payload extents. `source_span` remains approximate and must not be expanded into fabricated exact offsets; `address_only` remains unmappable. The report must list unresolved, ambiguous, unsupported and unverified ranges explicitly. Mapping is read-only and does not authorize optimization.

### Stage 3: opt-in, dry-run planning

Only a separate, explicit planning command may consume a complete, identity-verified mapping report to produce a hot-range/entry layout proposal. It must preserve request frequency and byte counts, retain provenance precision, and avoid treating per-bucket durations as additive device time. The plan must state its coverage and identity prerequisites and include unresolved ranges and confidence/quality limits. Opening an archive or inspecting a profile must never invoke this stage automatically.

Any later archive rewrite must preserve table order and logical entry identity, keep the source untouched, write to a distinct output, emit before/after offset manifests, and pass structural plus deep read-back verification. Warm-up may only read selected ranges into the host OS cache; it does not load assets into the game's address space and does not guarantee lower in-game latency.

No profile should automatically trigger file selection for upload, mapping, prefetch, warm-up, or archive rewriting.

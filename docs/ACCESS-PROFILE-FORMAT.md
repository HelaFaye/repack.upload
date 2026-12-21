# Access-profile interchange format

**Status:** draft contract for the first versioned profile importer/exporter. This document is a design contract, not a claim that current OpenEra or vicerpf builds already write or consume this format.

## Why a new format is needed

OpenEra currently writes a human-readable `access.txt`. It is useful for local inspection, but it is not a safe or complete interchange format:

- the current OpenEra feature branch prints at most 128 ranges, ordered by request count, and reports the shown, total, and omitted counts; it is still incomplete when more than 128 ranges exist;
- it has no machine-readable schema version or complete run context;
- an `address_only` row contains a process virtual address in its offset column;
- the per-range duration is source-operation time, not physical storage latency;
- a range row is a 64 KiB aggregate, not a byte-exact trace.

Do not build an importer that treats the current text report as a complete profile. Do not use it to reorder/repack an archive. Add a versioned structured exporter with explicit truncation, privacy, and coverage metadata first.

## Goals and non-goals

The format must preserve repeated accesses to the same ranges and distinguish file reads from explicit memory-source reads. It must carry enough provenance to map only verified source ranges to an archive and its stored entries/chunks. It must also state what the producer did not observe.

It is not a payload format, a game-file manifest, a decryption-key container, a replay trace, a CPU/GPU profiler, or a permission to upload title data.

## Version 1 envelope

The first version is UTF-8 JSON with this top-level shape:

```json
{
  "format": "repack.upload/access-profile",
  "format_version": 1,
  "producer": {
    "name": "OpenEra",
    "revision": "git-commit",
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
      "os": null,
      "architecture": null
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
    "sampling": "complete_for_declared_event_sources",
    "ranges_complete": true,
    "omitted_range_count": 0,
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
    }
  ],
  "totals": {
    "file_requests": 3,
    "file_bytes": 98304,
    "memory_requests": 2,
    "memory_bytes": 65536,
    "unattributed_memory_requests": 0
  }
}
```

The example values are synthetic. Producers must not fill unknown fields with guesses. Use `null` or the stated `unknown`/ `not_observed` value until an actual measurement is available.

## Field semantics

- `format` and `format_version` identify the format. Unknown major versions must be rejected, not interpreted best-effort.
- `producer.revision` pins the exact source/build that collected the profile. A version string alone is not sufficient for reproducibility.
- `run` describes the collection context. Timestamps are RFC 3339 UTC. `cache_state` is one of `cold`, `warm`, or `unknown`; `storage.medium` is a declared value such as `nvme`, `ssd`, `hdd`, `network`, or `unknown`.
- `coverage.event_sources` explicitly lists observed event sources. A DirectStorage memory-source request is not an arbitrary CPU memory load. Do not mark CPU/GPU or ordinary file I/O as observed unless a dedicated collector actually instruments it.
- `sampling` must describe whether the declared event sources are complete or sampled. If sampled, include the actual sampling method and rate in a future compatible extension; do not call a sample count exact.
- `ranges_complete` is true only if every range produced by the collector is present. If a producer truncates, it must set it to false and give an exact `omitted_range_count` when known. Consumers must reject incomplete profiles for layout optimization; they may display them as incomplete observations.
- Each `source_id` references one `sources` item. `path` is normalized and relative to the title's data root; absolute host paths are forbidden. `size_bytes` and `sha256` identify the actual source file when available. A missing fingerprint must be treated as an unverified source match.
- For `precision: "exact"`, `offset_bytes` is the base of the source's 64 KiB bucket and `bin_size_bytes` is 65536. Byte totals are observed bytes intersecting that bucket; request counts are the number of requests intersecting the bucket. A request spanning several buckets contributes one request to each touched bucket.
- For `precision: "source_span"`, `offset_bytes` is the known source-span start and `extent_bytes` is the complete source span. This is approximate provenance for transformed/decompressed data, not a one-to-one byte map. Do not split it into inferred exact buckets.
- For `precision: "address_only"`, `source_id` and `offset_bytes` must be null; `extent_bytes` may describe the observed memory range. Never serialize the raw process address. Address-only observations cannot map to archive entries and must not affect repack priorities.
- `file_requests`/ `file_bytes` describe file-backed DirectStorage operations. `memory_requests`/ `memory_bytes` describe explicit DirectStorage memory-source operations, possibly attributed through a tracked memory origin. They are not interchangeable.
- `duration_ns` accumulates measured source-operation time. For an operation touching multiple exact buckets, its full duration is associated with each touched bucket. Consumers must not sum these row durations to estimate total wall time or physical-device latency.
- `totals` summarize the run. Per-range counts are bucket-local, so summing request counts across all ranges can double-count a single multi-bucket operation. Consumers should use the explicit totals for run totals.

## Privacy and transfer policy

A raw profile is local-only by default. It can disclose title-relative paths, build identifiers, workload names, exact offsets, access frequencies, and timing patterns. An `address_only` row must never reveal a process address, even in a local interchange export.

A profile intended for transfer must pass a separate sanitization step and policy decision:
- remove title-relative paths and identifying build/workload labels unless expressly approved;
- retain opaque source IDs only when they are useful and permitted;
- remove raw host paths, process addresses, tokens, keys, and signed URLs;
- do not upload real game files, archives, assets, executable, memory dumps, or decrypted payloads;
- use encryption only after authorization; encryption does not make restricted data transferable.

Sanitization can make a profile unsuitable for mapping back to a local archive. Keep the local mapping profile and a sanitized shareable aggregate as separate artifacts with different permissions.

## Mapping a profile to vicerpf

The consumer must first match each source path to a file in the selected game/package root and verify its size and SHA-256 when available. If source identity is missing or mismatched, mark it unresolved. Do not quietly match by basename.

For an exact range, map the half-open interval `[offset_bytes, offset_bytes + bin_size_bytes)` to the archive's stored entry extents and chunk descriptors. A range may intersect more than one entry or chunk; preserve all intersections and their byte counts. Do not attribute the entire bucket to one entry when it crosses a boundary. For a source span, preserve the full approximate span and only map it where the entire relationship is defensible. Address-only ranges are not mappable.

A file offset is not automatically a decoded asset offset. vicerpf must distinguish archive headers, tables, padding, entry data, chunk boundaries, and nested archives. Mapping to an entry is a separate, verifiable step.

## Separate load plans from repack plans

A future `vicerpf profile inspect` should be read-only and report profile quality, coverage, source matches, range-to-entry intersections, and unmapped/ambiguous ranges.

A future `vicerpf profile plan` may produce an explicit hot-range / entry plan. A separate optional warm-up action may read selected ranges to warm the host OS cache, but this does not load assets into the game's address space or guarantee lower in-game latency. Do not claim it does.

A future profile-guided repack must be an explicit operation with:
- a complete and source-matched profile;
- a dry-run layout plan and before/after offset manifest;
- preservation of archive table order and logical entry identity;
- an untouched source archive and a distinct output path;
- structural verification and deep read-back tests;
- comparative cold/warm benchmarks on each target storage medium.

No profile should automatically trigger prefetch, warm-up, file selection for upload, or archive rewriting. Keep these actions separate and opt-in.

## Current state

- OpenEra currently emits only `access.txt`; it does not yet emit this versioned JSON format.
- Current `access.txt` is human-readable and prints at most 128 ranges. The current OpenEra feature branch identifies the shown, total, and omitted counts, but the report is still incomplete when more than 128 ranges exist and has no stable machine-readable schema.
- The DirectStorage collector does not observe arbitrary CPU loads/stores, GPU shader reads, or all ordinary OS file I/O.
- `vicerpf` currently supports archive read/write and repack operations but has no profile importer or profile-guided layout/warm-up command.
- This contract must be implemented and validated on synthetic profiles before any real profile is used.

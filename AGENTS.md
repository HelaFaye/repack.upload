# AGENTS.md — repack.upload

## Repository role

`repack.upload` owns policy-checked file selection, placeholder repacking, local staging, encryption at rest/in transit, and temporary-transfer lifecycle. Keep those concerns here.

It is not an archive-format implementation and must not become a second `vicerpf`. Use explicit, versioned interfaces for archive-aware consumers such as `vicerpf`; do not copy or fork their archive parser/writer into this repository. A profile import must not silently modify an archive or launch a game.

The repository is public. Treat every file, log, fixture, example, CI artifact, and generated manifest as public unless it is demonstrably protected by an approved private system. Do not put real title data or real access profiles in this repository.

## Work before code

1. Read this file first and inspect the target branch, current README, relevant docs, and open pull requests.
2. Preserve existing branches and work. Do not reset, force-push, reclone over a working tree, rewrite another branch, or cancel a running CI job unless the user explicitly directs it.
3. Keep changes scoped to this repository's policy/staging responsibilities. Record assumptions and unresolved policy questions rather than silently deciding them.
4. Prefer small, testable commits. Do not claim a security property based only on a comment or documentation; add tests for the enforcement boundary.
5. Use synthetic fixtures in CI. Never make a CI test depend on a game installation, game archive, executable, key, real trace, or a user's private storage.

## Data authorization and classification

**Default deny.** A file being selectable, encrypted, compressed, renamed, split, or placed in a placeholder archive does not make it authorized for transfer or publication.

Allowed by default:
- synthetic fixtures and generated placeholders that contain no copied title content;
- source and data that the user owns or is explicitly authorized to distribute;
- material with a verified licence that permits the intended transfer and destination;
- non-sensitive manifests and aggregate metrics explicitly classified as shareable.

Restricted by default:
- game executables, archives, extracted assets, textures, audio, models, scripts, maps, saves, firmware, ROMs, memory dumps, decrypted data, private SDK material, keys, certificates, cipher tables, and other proprietary or access-controlled content;
- raw runtime traces, file paths, offsets, process addresses, title/build identifiers, workload names, and access frequencies that could reveal proprietary asset structure or runtime behavior;
- credentials, access tokens, encryption keys, signed URLs, and transfer secrets.

Do not select, stage, repack, or upload restricted data unless a separate, documented authorization and policy explicitly permits that exact data class, purpose, destination, and retention period. Ambiguous provenance or permission is a rejection, not a warning.

Encryption is mandatory for every transfer through a public or externally reachable URL. Plaintext uploads to public URLs are prohibited. The applicable authorization must explicitly cover the exact payload class, purpose, destination, CI use, and retention in encrypted form; approval for encrypted transfer does not authorize plaintext upload. Encryption does not independently grant rights to copy or distribute a payload. Use a vetted authenticated-encryption implementation; do not invent cryptography. Do not commit keys, print them, place them in command arguments, or bundle unwrapped keys with ciphertext. Keep key management separate from public object storage and public CI logs/artifacts. Never promise secure deletion from ordinary storage; perform best-effort cleanup and disclose its limits.

## File-selection boundary

- Resolve and canonicalize the selected path before policy evaluation. Ensure it remains under an explicitly approved root.
- Reject path traversal, absolute-path escape, symlinks/reparse points, device files, sockets, pipes, unexpected hard links, and path components that change during selection/staging. Re-check immediately before reading and staging to reduce TOCTOU risk.
- Use an explicit allowlist for data classes and destination policies. Extension or filename alone is not proof of content type or authorization; validate file type/signature where applicable.
- Record the policy rule, source identity, byte length, and SHA-256 digest for every staged item. A failed or indeterminate hash/verification rejects the item.
- Do not follow nested archives or extract their contents as a side effect of selecting a file. Archive inspection belongs to the archive-aware consumer and must be explicit.
- Do not overwrite the source. Stage into a fresh, job-scoped directory and publish the final staged result atomically only after all checks pass.

## Placeholder and repack behavior

- Placeholder output must be synthetic, deterministic where practical, visibly identified as a placeholder, and structurally separated from actual user data.
- Never copy proprietary payload bytes into placeholders. Do not make a placeholder look like a valid game archive or a valid replacement asset unless a synthetic test explicitly requires that format and cannot be mistaken for a real asset.
- Keep placeholder generation separate from archive rewriting. A placeholder is not a substitute for a verified archive rebuild.
- Any future profile-guided archive layout change must be explicit, produce a dry-run plan and before/after manifest, preserve the original, and pass format verification before it can be used. No automatic repack, prefetch, load order, or archive mutation from an unqualified profile.

## Access profiles and profile-guided use

Read `docs/ACCESS-PROFILE-FORMAT.md` before changing profile handling.

- Distinguish file-source I/O, DirectStorage memory-source operations, sampled CPU memory reads, and shader/GPU accesses. Never present one as another.
- The current OpenEra/SixEra runtime emits versioned `access.json` with all stored ranges and redacted process addresses. The companion `access.txt` is capped at 128 ranges and can contain raw process addresses; never use it as an import source.
- Keep both profile files local by default. `access.json` still exposes title-relative paths, offsets, access frequencies, and timing, and its current producer leaves source size/hash and run identity fields null.
- Require `ranges_complete == true` and independently verified source identity before considering any profile for entry mapping or layout planning. `dropped_event_count > 0`, missing fingerprints, or ambiguous mappings must block optimization.
- Preserve repeated request counts, byte counts, offset granularity, provenance precision, and capture coverage. Never expand a coarse bucket into invented byte-level accesses.
- Preserve the difference between `exact`, `source_span`, and `address_only`. A source span is approximate; address-only data cannot be joined to an archive entry.
- Never export raw process virtual addresses. Do not upload raw paths, offsets, title/build identifiers, workload identifiers, or real profiles by default. Publicly transferable profiles require explicit approval and a sanitization step; sanitization must not leave enough data to reconstruct a restricted asset map.
- Treat missing ranges, truncation, sampling, unknown provenance, mismatched archive hashes/builds, or incomplete coverage as explicit quality flags. Incomplete data cannot be described as a complete access profile.
- Do not sum per-bucket operation durations as though they were disjoint device times. A single operation may contribute its full duration to multiple buckets.
- Compare cold/warm state, storage medium, hardware, driver, workload, and title/build before drawing storage-performance conclusions. DirectStorage source-operation duration is not physical-device service latency.
- Start with read-only inspection and a profile-to-entry mapping report. Only later add a separate load/warm plan or repack plan. A vicerpf profile feature must be opt-in and must never run automatically from opening an archive.

## Staging and transfer lifecycle

- Use unique per-job staging directories with restrictive permissions. Do not share writable temp directories across jobs or users.
- Keep staged plaintext local and short-lived. Encrypt approved payloads before remote transfer; use authenticated encryption and verify integrity after decrypting.
- Publicly reachable URLs are permitted only for authenticated-encryption ciphertext, never plaintext. Use short-lived, narrowly scoped expiring links (or a brokered stream), immutable object identity, no bucket listing, and explicit retention/deletion. Treat each URL as a bearer secret: redact it from logs and outputs. Obtain decryption capability separately through an authenticated, least-privilege channel; never place the key or an unwrapped data key in the URL.
- Apply a configurable maximum object size, file count, total staged bytes, and retention interval before upload begins.
- On success, failure, cancellation, or process restart, remove temporary plaintext and abandoned transfer state on a best-effort basis. A cleanup failure must be visible and must not be reported as successful cleanup.
- Do not log file contents, keys, tokens, full sensitive paths, raw access profiles, or signed URLs. Redact errors and diagnostics at the logging boundary.
- A transfer manifest must distinguish source hash, encrypted-object hash, placeholder status, policy decision, destination, and expiry. Never treat ciphertext hash as proof that the plaintext was authorized.

## Testing and review gates

Use synthetic files with generated contents and clearly fake paths/addresses for the default CI suite. Non-synthetic CI payloads are permitted only when the exact data class, purpose, destination, runner/workflow identity, and retention period have been explicitly authorized and recorded. Possession of a local copy does not by itself establish permission to copy proprietary or access-controlled content to a third-party CI provider or external storage. Keep non-synthetic payloads in private external storage; never place them in this public repository, public caches, logs, or workflow artifacts. Restrict retrieval to trusted workflows and protected refs/environments; deny fork pull requests, untrusted branches, and workflows that execute unreviewed code access to payloads. Cover:
- path traversal, symlink/reparse and TOCTOU handling;
- default-deny and allowlist behavior, including ambiguous and unsupported file types;
- maximum file/count/size limits;
- stable hashes and atomic stage publication;
- encryption/decryption round-trip and authentication failure;
- expiry and cleanup on success/failure/cancellation;
- placeholder isolation from real data;
- profile-version rejection, truncation/sampling flags, precision handling, address redaction, source mismatch and incomplete mapping;
- no source mutation during plan or dry-run operations.

Public CI artifacts must contain only synthetic data and non-sensitive diagnostics. Authorized non-synthetic CI payloads may be fetched at runtime from external storage through a short-lived, narrowly scoped URL or transfer lease, but the externally reachable object must contain ciphertext only. Decrypt only in the trusted job's ephemeral workspace after separate authorization for key release. Do not publish a real profile, title file, plaintext stage, encryption key, access token, signed URL, or private transfer URL as a workflow artifact.

## Completion report

For every substantive change, report the branch and commit, tests actually run, checks still pending, the exact data classes supported, and any limitations. Distinguish implemented behavior from a proposed future workflow. Never claim a real-game, real-storage, or hardware result without a corresponding run and evidence.

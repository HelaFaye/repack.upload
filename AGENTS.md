# AGENTS.md — repack.upload

## Repository role

`repack.upload` owns policy-checked file selection, placeholder repacking, local staging, encryption at rest/in transit, and temporary-transfer lifecycle. Keep those concerns here.

It is not an archive-format implementation and must not become a second `vicerpf`. Use explicit, versioned interfaces for archive-aware consumers such as `vicerpf`; do not copy or fork their archive parser/writer into this repository. A profile import must not silently modify an archive or launch a game.

The repository is public. Treat every file, log, fixture, example, CI artifact, cache entry, and generated manifest as public unless it is demonstrably protected by an approved access-controlled system. Sensitive payload bytes may be retained in artifacts or caches only as authenticated ciphertext; keep decryption keys and authorization separate, and minimize exposed filenames, sizes, identifiers, timing, and other metadata. Never persist plaintext sensitive payloads or keys in artifacts, caches, cache saves/restores, promoted entries, post-job snapshots, logs, or manifests.

## Work before code

1. Read this file first and inspect the target branch, current README, relevant docs, and open pull requests.
2. Preserve existing branches and work. Do not reset, force-push, reclone over a working tree, rewrite another branch, or cancel a running CI job unless the user explicitly directs it.
3. Keep changes scoped to this repository's policy/staging responsibilities. Record assumptions and unresolved policy questions rather than silently deciding them.
4. Prefer small, testable commits. Do not claim a security property based only on a comment or documentation; add tests for the enforcement boundary.
5. CI fixtures do not have to be synthetic. Synthetic fixtures are useful for hermetic unit tests, but non-synthetic fixtures are permitted only when the exact data class, purpose, source, destination, trusted runner/workflow identity, and retention are explicitly authorized and recorded. Deliver approved private payloads only through the protected local broker and encrypted Magic Wormhole path. Keep plaintext out of the public repository, logs, caches, and artifacts; retain ciphertext in artifacts/caches only under the separately authorized encrypted-persistence rules below. Do not make ordinary CI jobs depend on a user's private storage or live game installation.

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

Authenticated encryption is mandatory before any sensitive payload crosses an external boundary or is persisted outside its trusted source. Plaintext sensitive payloads must never be uploaded to artifacts/caches or left in public URLs. Artifacts and caches—including cache saves, restored copies, promotions, and post-job snapshots—may contain sensitive payload bytes only as authenticated ciphertext. This may include publicly readable artifact/cache storage only when the ciphertext is independently secure, the encryption key is not stored with it, and the exact storage destination, readers, retention, and use are authorized. Treat filenames, object sizes, access patterns, timestamps, IDs, and manifests as potentially sensitive metadata and minimize or separately protect them. Decryption keys must be delivered through a separate authenticated, short-lived authorization path to the exact trusted workflow/job; never cache, artifact, log, or bundle unwrapped keys with ciphertext. Use a vetted authenticated-encryption implementation; do not invent cryptography. Encryption protects confidentiality but does not independently grant rights to copy, distribute, or use a payload. Never promise secure deletion from ordinary storage; enforce retention/expiry and perform best-effort cleanup while disclosing its limits.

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
- Keep staged plaintext local and short-lived. File-level authenticated encryption is mandatory before external transfer or persisted artifact/cache storage, including transfers that also use Magic Wormhole. Use a purpose-separated per-payload key, authenticate metadata/chunks, and verify ciphertext and plaintext integrity before publication. Any retained artifact/cache object must be ciphertext-only; never let post-job cache-save behavior capture a decrypted workspace. Keep its key and any sensitive manifest outside the artifact/cache.
- Publicly reachable HTTP URLs may carry authenticated-encryption ciphertext only, never plaintext. The preferred peer-to-peer CI data plane is Magic Wormhole: it does not publish a download URL; it establishes a one-time code-based session and carries an already-file-encrypted payload over end-to-end encrypted Transit records. Do not describe a Wormhole code as a URL or promise a URL TTL.
- Treat all peer-supplied Transit hints as untrusted network destinations. Disable direct listening and accept only relay-v1 endpoints that exactly match the locally configured Transit relay; never connect to peer-selected direct-tcp-v1, tor-tcp-v1, or alternate relay hosts. Deliver the code through a separate authenticated, one-time control channel; never log it or place it in workflow output/artifacts. Enforce a job-scoped absolute deadline and revoke/close failed or completed sessions.
- Apply a configurable maximum object size, file count, total staged bytes, and retention interval before upload begins.
- On success, failure, cancellation, or process restart, remove temporary plaintext and abandoned transfer state on a best-effort basis. A cleanup failure must be visible and must not be reported as successful cleanup.
- Do not log file contents, keys, tokens, full sensitive paths, raw access profiles, or signed URLs. Redact errors and diagnostics at the logging boundary.
- A transfer manifest must distinguish source hash, transport-encryption status, placeholder status, policy decision, approved destination/workflow, and lease expiry. For Magic Wormhole, record the session/code identifier only as a non-secret correlation ID; never persist the code itself. Never treat successful encryption or a hash as proof that the plaintext was authorized.

## Testing and review gates

Use hermetic CI fixtures. They do not have to be synthetic: non-synthetic fixtures are permitted only when the exact data class, purpose, source, destination, runner/workflow identity, and retention period have been explicitly authorized and recorded. Possession of a local copy does not by itself establish permission to copy proprietary or access-controlled content to a third-party CI provider or external storage. Keep non-synthetic plaintext payloads and raw profiles in private external storage; never place plaintext in this public repository, caches, logs, or workflow artifacts. Explicitly approved sensitive payload bytes may be retained in artifacts/caches only as authenticated ciphertext under the separate-key, access-scope, metadata-minimization and expiry rules above. Restrict retrieval to trusted workflows and protected refs/environments; deny fork pull requests, untrusted branches, and workflows that execute unreviewed code access to payloads. Cover:
- path traversal, symlink/reparse and TOCTOU handling;
- default-deny and allowlist behavior, including ambiguous and unsupported file types;
- maximum file/count/size limits;
- stable hashes and atomic stage publication;
- encryption/decryption round-trip and authentication failure;
- expiry and cleanup on success/failure/cancellation;
- placeholder isolation from real data;
- profile-version rejection, truncation/sampling flags, precision handling, address redaction, source mismatch and incomplete mapping;
- no source mutation during plan or dry-run operations.

Public CI artifacts and caches may contain synthetic data, non-sensitive diagnostics, and explicitly authorized sensitive data only in authenticated-encryption ciphertext form. The same rule applies to cache saves/restores, cache promotions, and post-job snapshots. Authorized non-synthetic CI payloads may be transferred to a trusted runner through Magic Wormhole after a policy decision and workflow-identity check. The code must travel only through a separate authenticated one-time control channel, never through logs or workflow outputs; it must not be stored with the ciphertext. File-level authenticated encryption is mandatory before the source passes payload bytes to Transit; Transit adds independent transport encryption. Derive a separate per-payload key from the established Wormhole session, and never persist that key in an artifact/cache. Do not publish a real profile, title file, plaintext stage, encryption key, access token, Wormhole code, signed URL, or private transfer URL as an artifact or cache member.

## Completion report

For every substantive change, report the branch and commit, tests actually run, checks still pending, the exact data classes supported, and any limitations. Distinguish implemented behavior from a proposed future workflow. Never claim a real-game, real-storage, or hardware result without a corresponding run and evidence.

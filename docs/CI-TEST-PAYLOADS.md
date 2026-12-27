# Private CI test-payload delivery

**Status:** Magic Wormhole is the selected data-plane design. The code-based transport contract is documented here; the source-side agent, one-time code broker, and CI integration are not implemented yet.

## Goal

Let trusted CI runners receive approved test payloads from the user's source machine without committing the payload to this public repository, publishing plaintext as a CI artifact, or using an unbounded public download URL.

A payload may be non-synthetic. Non-synthetic use is an explicit, auditable authorization for the exact file class, purpose, source, destination, CI workflow, and retention. Encryption does not create permission to copy or distribute a file.

## Why Magic Wormhole

Use the upstream `magic-wormhole` Python implementation:

- The peers establish a shared secret using the Wormhole code and PAKE protocol. The mailbox server relays encrypted rendezvous/control messages; it does not learn the shared secret.
- Bulk files use the Transit protocol. Transit prefers a direct peer-to-peer connection and falls back to a relay if direct connectivity fails.
- Transit records use authenticated encryption and provide confidentiality, integrity, and ordering. A transit relay can observe connection metadata and terminate a connection, but cannot read or silently modify the payload records.
- Wormhole codes are single-use rendezvous credentials. The receiver can allocate a code first (`receive --allocate`); the sender joins it with `send --code`.
- The documented default code is two words (16 bits of entropy). Automation must request a longer code via the library's `allocate_code(length=...)` API; use at least five words and pin/test the upstream version.

References: upstream [protocol/API introduction](https://magic-wormhole.readthedocs.io/en/latest/introduction.html), [Transit protocol](https://magic-wormhole.readthedocs.io/en/latest/transit.html), [file-transfer protocol](https://magic-wormhole.readthedocs.io/en/latest/file-transfer-protocol.html), [CLI details](https://magic-wormhole.readthedocs.io/en/latest/using-the-cli.html), and [source repository](https://github.com/magic-wormhole/magic-wormhole).

**Important distinction:** Magic Wormhole does not produce an HTTP download URL or host a persistent file for later download. It creates a short-lived code-based session between two live endpoints. Do not describe a Wormhole code as a URL or claim it has an object-store URL TTL.

## Data-plane flow

1. **Authorize locally.** Resolve the selected source beneath an explicitly approved root. Reject path escapes, symlinks/reparse points, special files, races, and unsupported link counts. Evaluate policy before reading bytes. Record the exact source size and SHA-256.
2. **CI authenticates.** The protected CI job obtains a GitHub Actions OIDC token. The coordinator validates the token and an explicit trust policy: repository identity, workflow path/revision, protected ref/environment, event type, run ID, and run attempt. Fork PRs and untrusted events are denied.
3. **CI allocates a receiver-first Wormhole.** The runner creates a Magic Wormhole session using a repack.upload-specific AppID, allocates a long code (at least five words), and starts its receiver. Do not parse CLI human output: upstream explicitly states that CLI output is not guaranteed to be machine-readable. Use the Python API for code allocation and session lifecycle.
4. **Deliver the code out of band.** The receiver publishes the one-time code and minimal lease metadata to a separate authenticated coordinator. The source-side agent polls or maintains an outbound connection to this coordinator, authenticates as an enrolled source agent, and redeems only a lease assigned to that agent and payload. The coordinator carries no payload bytes and is not a file store. The code is a bearer credential: it must never appear in logs, workflow outputs, artifacts, command arguments, or public repository content.
5. **Sender joins.** The source agent rechecks the policy decision and source identity, then joins the receiver's Wormhole session using the allocated code. Both peers use the same AppID and mailbox relay. A unique AppID prevents accidental cross-talk with unrelated Wormhole applications.
6. **Transfer over Transit.** Negotiate Transit hints over the encrypted Wormhole record pipe, derive the Transit key from the shared Wormhole session using an application-specific purpose string, and stream the payload through the record pipe. Prefer a direct connection; fall back to the configured Transit relay when necessary. The relay sees endpoint metadata and traffic shape, not plaintext.
7. **Decrypt before use.** The source agent derives a per-payload key from the established Wormhole session with the dedicated purpose `org.helafaye.repack-upload/ci-payload/file-encryption/v1/<transfer_id>`. It encrypts the entire source into a new mode-0600 ciphertext staging file before opening Transit or sending any payload bytes. The authenticated manifest travels in the encrypted Wormhole control channel; no key is included. The receiver derives the same per-payload key, receives the ciphertext into a unique private file, verifies the exact ciphertext length/hash, then decrypts into a separate mode-0600 temporary plaintext file. Chunked ChaCha20-Poly1305 authenticates each chunk and binds it to the transfer manifest and sequence number. Verify exact plaintext length and SHA-256, flush and close, and only then atomically publish it into the job's private workspace. Any mismatch, missing acknowledgement, expired lease, or protocol error rejects and removes partial ciphertext/plaintext. Tests must not run against unverified or partial files.
8. **Consume and clean up.** Codes are single-use. Close the Wormhole and Transit session after success, failure, timeout, or cancellation; mark the coordinator lease consumed/revoked. Delete partial plaintext on failure and remove the completed plaintext from the ephemeral workspace after the job. Cleanup is best-effort and must report failures honestly.

## Automated code handoff through GitHub Actions Secrets

No separate hosted broker is required for the first implementation. The source-side agent can use the GitHub Actions Secrets API as a short-lived control channel. GitHub stores only the one-time Wormhole code, encrypted to GitHub's repository public key; it never receives payload bytes, the per-payload encryption key, or a plaintext manifest.

1. The source agent performs local policy authorization, creates a Magic Wormhole sender session, calls `allocate_code(length=8)`, and retains that same live Wormhole object for the transfer.
2. The agent obtains the repository Actions public key and uses libsodium sealed-box encryption (PyNaCl) to set one fixed repository secret, `REPUPLOAD_WORMHOLE_CODE`, through the GitHub REST API. The cleartext code exists only in source-agent memory and the runner's step environment.
3. The agent dispatches `.github/workflows/payload-receiver.yml` on the protected `main` ref with only a payload ID and random transfer ID. The workflow is `workflow_dispatch`-only, permits the repository owner as the dispatch actor, and is serialized with a single-transfer concurrency group. It never accepts an arbitrary branch or code as workflow input.
4. The receiver step reads the fixed secret into memory, calls `set_code()`, and waits for the source peer. It must not print the environment or pass the code as a command-line argument.
5. Once the source observes successful Wormhole peer verification, it deletes `REPUPLOAD_WORMHOLE_CODE` through the GitHub REST API. The code has already been consumed by the one-time session. The source agent also deletes the secret on timeout or failure and retries cleanup on its next startup if the previous process was interrupted.
6. The source and receiver perform file-level encryption, manifest validation, Transit transfer, decryption and hash checks as specified above.

The source agent needs a narrowly scoped GitHub credential held locally in the OS keyring (or another OS-protected secret store) with permission to write Actions secrets and dispatch the dedicated workflow. Do not put this credential in Git, workflow inputs, or runner secrets. Prefer a dedicated GitHub App installation token where practical; a fine-grained PAT is an acceptable initial development option. The Actions workflow itself needs only `contents: read` and access to the fixed repository secret; it does not need to write repository secrets.

Security constraints:
- The workflow runs only from protected `main`, only for the repository owner actor, and only for `workflow_dispatch`; fork PRs and arbitrary PR branches cannot access the code.
- The only secret reference is the fixed `REPUPLOAD_WORMHOLE_CODE` name. Do not accept a user-selected secret name or dynamically index the `secrets` context.
- Enforce one active transfer per repository. The source agent must hold a local lock for the full lifecycle; workflow concurrency is a second guard, not a substitute for the local lock.
- Enforce an application-level absolute lease deadline (initial target: 10 minutes, configurable within a strict maximum). If the receiver is not verified before expiry, close the Wormhole session and delete the secret. A queued workflow must not cause the source agent to reuse the old code.
- Delete the secret after peer verification and on every failure/timeout path. Because GitHub secrets have no per-secret TTL, startup recovery must remove any leftover fixed-name secret before creating a new transfer.
- Redact the code from logs, exceptions, traces, shell arguments, workflow outputs, and artifacts. Avoid shell tracing around the receive step.
- The workflow must check the actor and ref at job entry and fail closed on any mismatch. Protect `main` with normal repository branch protections and review requirements.

This control channel is intentionally GitHub-specific but does not couple the payload data plane to GitHub: Magic Wormhole still carries the file-encrypted bytes directly or through its Transit relay. A future multi-source or non-GitHub integration can add a different code-delivery adapter without changing the payload encryption format.

## Expiry and reliability

Magic Wormhole codes are single-use, but the public mailbox service's cleanup interval is not a per-transfer expiry policy. The mailbox-server operations documentation describes pruning inactive channels after roughly ten minutes by default. Therefore:

- enforce an application-level absolute lease deadline (initial target: 5 minutes);
- separately enforce a maximum active transfer duration and inactivity timeout;
- close the peer sessions and revoke the coordinator lease on timeout;
- never reuse a code after success, cancellation, or uncertain transfer outcome;
- retry by creating a new Wormhole session and code, then start from the beginning unless a separately designed and tested chunk-resume protocol is added.

The upstream project says its public mailbox/transit relays are provided on a best-effort basis and does not guarantee their performance or uptime. For production reliability, keep both endpoints configurable and support a self-hosted mailbox relay and Transit relay. Both peers must use the same mailbox relay; Transit can use configured relay hints. Test direct and relayed connectivity independently.

## Encryption and payload policy

**File-level encryption before transfer is mandatory.** Transit encryption is an additional transport layer, not a replacement for payload encryption.

The implemented `repack_upload.payload_crypto` primitive:
- derives a unique 32-byte key from the established Wormhole session using a purpose string scoped to the random transfer ID;
- uses chunked ChaCha20-Poly1305 with a unique nonce per record and authenticated associated data binding each chunk to the manifest and sequence number;
- writes a ciphertext-only staging file before Transit is opened;
- authenticates the manifest, ciphertext size/hash, every chunk, and the final plaintext size/hash;
- creates outputs exclusively with restrictive permissions and removes incomplete files on failure.

The manifest and key never travel through the coordinator. The manifest is sent in the Wormhole-encrypted control channel; the key is independently derived by both peers and never serialized. The receiver does not expose plaintext to tests until the complete ciphertext has been received, decrypted, and verified. The transport itself is then encrypted again by Magic Wormhole Transit. The transit relay does not receive plaintext.

This is encryption in transit and temporary encrypted staging. It does not automatically provide durable at-rest encryption after a plaintext file is published in the runner workspace. The runner workspace must be ephemeral and access-controlled; clean up plaintext after the job. If policy requires the payload to remain encrypted even after receipt, do not publish the plaintext file—change the test harness to consume a decrypted stream or in-memory data, subject to resource limits.

The authorization decision still covers the exact payload and its use in CI. Do not bypass DRM, access controls, or third-party encryption. Possession of a local copy is not evidence that it may be copied to hosted CI.

## GitHub Actions trust policy

- Grant `id-token: write` only to the dedicated payload-receive job.
- Use a protected GitHub Environment for non-synthetic payload access.
- Validate repository ID, workflow identity/revision, ref, event type, environment, run ID, and run attempt as applicable.
- Deny fork pull requests, Dependabot events, `pull_request_target`, unreviewed branches, and workflows that execute untrusted code before payload access.
- Do not execute untrusted pull-request code while plaintext or the Wormhole code is available. If a candidate revision needs testing against restricted data, require explicit maintainer approval and isolate data access from candidate-controlled code.
- Give the job only the minimum token permissions required for OIDC and non-sensitive status reporting.
- Do not publish real payloads, partial transfers, plaintext stages, Wormhole codes, or broker credentials as workflow artifacts or logs.

## CI test strategy

The default CI suite remains hermetic with generated test payloads. The protected integration suite may transfer authorized non-synthetic payloads through the broker and Magic Wormhole.

Test coverage must include:
- longer code allocation, wrong code, code reuse, expired lease, and code redaction;
- OIDC claim allow/deny matrix, wrong source agent, wrong payload assignment, revoked/consumed lease, and run-attempt mismatch;
- direct connection and transit-relay fallback;
- corrupted/truncated/reordered records, exact length/hash mismatch, and receiver acknowledgement failure;
- receiver cancellation, sender disappearance, connection interruption, whole-transfer retry with a new code, and timeout enforcement;
- path traversal/symlink/reparse/TOCTOU selection, maximum file/byte quotas, atomic publication, and cleanup failures;
- no payload bytes, plaintext, code, or credentials in public workflow artifacts/logs.

Do not depend on the upstream public relays in ordinary CI tests. Use a local test mailbox server and Transit relay where practical, or mocked adapters for unit tests. Run a small protected end-to-end test only after the coordinator and source-agent enrollment flow is implemented.

## Implementation status

Implemented foundation:
- Python package and exact Magic Wormhole runtime pin (`magic-wormhole==0.25.0`);
- chunked file-level AEAD encryption/decryption primitive, with per-transfer Wormhole-derived keys;
- synthetic unit tests for empty, boundary-sized, multi-chunk, wrong-key, tampering, truncation, symlink, and exclusive-output cases;
- GitHub Actions unit-test workflow.

Still not implemented:
- payload registry and local policy-gated source selection;
- Magic Wormhole peer/session adapter using the pinned release;
- source-side agent and enrollment;
- one-time control channel that delivers the code to the source agent without exposing it;
- GitHub Actions receiver workflow and runner policy gate;
- end-to-end tests against local mailbox and Transit relays;
- protected non-synthetic integration workflow and relay deployment documentation.

Do not report the feature as ready until both peers can complete an end-to-end encrypted transfer, the one-time control lease expires/revokes correctly, and the exact trusted workflow passes its integration checks.

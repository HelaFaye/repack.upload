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
- The documented default code is two words (16 bits of entropy). Automation must request a longer code via the library's `allocate_code(length=...)` API; the implementation allocates eight words and pins the upstream version.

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

## Local broker and encrypted control plane

Run the source-side broker on the machine that holds the approved files. It binds only to loopback (default `127.0.0.1:8765`). To make it reachable by hosted CI, expose that one endpoint through an HTTPS reverse tunnel or authenticated ingress of your choice. The tunnel is only the request/control path; bulk payload bytes never pass through it.

The tunnel must not learn the OIDC token or Wormhole code. The control channel uses libsodium sealed boxes end to end:

1. **Create the broker keypair locally.** Run `repack-upload keygen --private-key /secure/path/broker-control.key`. The private key is created with mode `0600` and stays on the source machine. Add the printed public key as the non-secret GitHub Actions repository variable `REPACK_UPLOAD_BROKER_PUBLIC_KEY`. Also set `REPACK_UPLOAD_BROKER_URL` to the broker's HTTPS tunnel URL.
2. **Configure the local broker.** Copy `broker-config.example.json` to a private local configuration file, set `control_private_key_path`, relay endpoints, local registry path, staging directory, GitHub repository/owner IDs, exact workflow identity, protected ref, event allowlist, actor allowlist, and required environment. Keep the file and key out of Git.
3. **Register payloads locally.** Copy `payload-registry.example.json` to the configured private registry. Each payload ID maps to an explicit list of files under a configured source root. The registry requires an explicit approval record, data class, purpose, approval reference, repository/workflow binding, permission for encrypted CI transfer, retention period, file-count limit, and byte limit. The runner can request only a registered payload ID; it cannot submit a path or arbitrary URL.
4. **Start the broker and tunnel.** Run `repack-upload broker --config /secure/path/broker-config.json` and start the reverse tunnel using your chosen provider. The broker refuses non-loopback bind addresses; TLS termination and public ingress are the tunnel's responsibility. The control protocol remains confidential and tamper-evident across that ingress.
5. **Runner creates an authenticated request.** The protected GitHub Actions job obtains an OIDC token with audience `repack-upload-broker`, generates a fresh ephemeral response keypair, and encrypts the complete request (payload ID, random request ID, OIDC token, and ephemeral public key) to the broker public key. The tunnel sees only the sealed request ciphertext.
6. **Broker validates and stages.** The broker decrypts the control envelope locally, validates the GitHub issuer, audience, signature and claims, checks the registry authorization against the workflow identity, builds a bounded ZIP bundle, and allocates an eight-word Magic Wormhole code. It returns the code sealed to the runner's ephemeral public key. The tunnel sees only the encrypted response, not the code.
7. **Runner redeems the one-time session.** The runner decrypts the response in memory and connects using the code. The local broker derives a separate file-encryption key from the verified Wormhole session, encrypts the complete bundle before opening the Transit data path, and transfers only ciphertext.
8. **Runner verifies and decrypts.** The runner checks ciphertext size and digest, decrypts into a private temporary file, authenticates every chunk and the manifest, verifies plaintext size and digest, and atomically publishes the bundle only after verification. The source broker deletes its staged ZIP/ciphertext after the transfer ends.

The local broker is the policy enforcement point and the source of truth for approved paths. A workflow request never controls the local filesystem path, file list, output filename, or relay settings.

## GitHub Actions trust policy

The provided `.github/workflows/payload-request.yml` is intentionally `workflow_dispatch`-only and runs only on protected `main` in the `payload-access` environment. It accepts a payload ID, not a path. The broker requires all of the following to match its local allowlist:

- immutable repository and owner IDs;
- exact `workflow_ref` and protected `ref`;
- allowed event name and actor ID;
- the protected GitHub Environment claim;
- `run_id` and `run_attempt` for one-request-per-attempt replay protection;
- optionally, an explicit allowlist of `workflow_sha` revisions.

Configure required reviewers for the `payload-access` environment and protect `main`. Configure the repository variables `REPACK_UPLOAD_BROKER_URL` and `REPACK_UPLOAD_BROKER_PUBLIC_KEY`. The public key is not a secret; the private key remains local.

The workflow has only `contents: read` and `id-token: write`; it needs no PAT, GitHub App private key, repository write permission, Actions secret, or cloud-storage credential. Deny fork pull requests, Dependabot events, `pull_request_target`, and unreviewed refs. Do not execute untrusted candidate code while decrypted plaintext is present.

The broker is intentionally single-transfer-at-a-time at first. It rejects duplicate run attempts and has a strict application-level lease deadline (default 10 minutes, configurable only within a bounded range). A restart kills active sessions; the same run attempt cannot replay its request, and a new workflow attempt must allocate a new code.

This design requires the local broker and tunnel to be online when a workflow requests a payload. If they are unavailable, the request fails closed; no payload is uploaded to a fallback store.

## Expiry and reliability

Magic Wormhole codes are single-use, but the public mailbox service's cleanup interval is not a per-transfer expiry policy. The mailbox-server operations documentation describes pruning inactive channels after roughly ten minutes by default. Therefore:

- enforce an application-level absolute lease deadline (initial target: 5 minutes, with a hard maximum of 10 minutes);
- separately enforce a maximum active transfer duration and inactivity timeout;
- close the peer sessions and delete the local staging state on timeout;
- never reuse a code after success, cancellation, or uncertain transfer outcome;
- retry from the beginning with a new GitHub workflow run attempt and a new Wormhole session/code; no chunk-resume protocol is currently implemented.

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

Do not depend on the upstream public relays in ordinary CI tests. Use a local test mailbox server and Transit relay where practical, or mocked adapters for unit tests. A protected live-transfer test must verify both the broker and hosted runner.

## Implementation status

Implemented foundation:
- Python package and exact Magic Wormhole runtime pin (`magic-wormhole==0.25.0`);
- chunked file-level AEAD encryption/decryption primitive and per-transfer Wormhole-derived key;
- deterministic ZIP bundle creation with symlink/path-traversal rejection and source-mutation checks;
- local payload registry with explicit encrypted-transfer/CI authorization and size/file limits;
- GitHub Actions OIDC issuer/audience/signature/claim validation;
- sealed-box control envelopes that hide the OIDC token and one-time Wormhole code from the reverse-tunnel provider;
- loopback-only local broker HTTP endpoint and an eight-word Magic Wormhole sender/receiver adapter;
- protected workflow-dispatch receiver template and ordinary CI unit tests.

Still requires local end-to-end validation:
- configure the private broker key, local payload registry, protected GitHub Environment, repository variables, and HTTPS tunnel;
- run a two-peer transfer against the configured mailbox and Transit relays;
- exercise expiry, cancellation, interruption, retry with a new run attempt, and process restart;
- validate the protected workflow against the repository's actual OIDC claims and branch/environment protection.

Do not report the feature as ready until both peers can complete an end-to-end encrypted transfer, the one-time control lease expires/revokes correctly, and the exact trusted workflow passes its integration checks.

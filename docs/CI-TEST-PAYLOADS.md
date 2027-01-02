# Private CI test-payload delivery

**Status:** The local broker, payload registry, OIDC validator, sealed control channel, Magic Wormhole transport adapter, file-encryption layer, and protected CI workflow template are implemented. A live broker-to-hosted-runner transfer and a real reverse-tunnel deployment still need end-to-end validation.

## Goal

Let trusted CI runners receive approved test payloads from the user's source machine without committing the payload to this public repository, publishing plaintext as a CI artifact, or using an unbounded public download URL.

A payload may be non-synthetic. Non-synthetic use is an explicit, auditable authorization for the exact file class, purpose, source, destination, CI workflow, and retention. Encryption does not create permission to copy or distribute a file.

## VIctory, OpenEra and SixEra test-infrastructure role

`repack.upload` is the **policy and fixture-delivery plane** for the wider OpenEra/SixEra testing effort. It is not the porting framework, archive parser, benchmark runner, compatibility matrix, or source of truth for upstream code selection.

Portwatch VI identifies candidate reference repositories and useful implementations. OpenEra and SixEra retain ownership of their own source selection, provenance records, port reviews, build logic, test definitions, and acceptance decisions:

- **OpenEra** remains the stricter integration target. A port or test integration must satisfy OpenEra's original `CONTRIBUTING.md` and project-specific review gates; availability of a fixture or successful CI run does not waive them.
- **SixEra** remains the broader development and comparison environment. It can exercise experimental ports and compare candidate behavior before any change is considered for OpenEra.
- **repack.upload** supplies only the explicitly authorized files or test corpora to a trusted runner. It does not decide that a Portwatch VI candidate is safe to copy, compatible, or ready to merge.

For each protected fixture registration, define a narrow payload ID for a specific test purpose and record the exact data class, source, destination repository/workflow, trusted runner identity, authorization reference, retention, file/byte limits, and expected source hashes where available. Use separate registrations when the purpose, destination, source set, or authorization differs. Do not create a broad catch-all payload for an entire game, project, or collection of upstream repositories.

The intended testing sequence is incremental: identify a Portwatch VI reference; record its provenance and applicable licence/permissions in the consuming project; implement and review the port there; define a named regression or comparison case; select the smallest fixture corpus that case requires; deliver it through this broker only when its exact CI use is authorized; and retain only approved, sanitized test results. Synthetic fixtures remain appropriate for hermetic tests. Non-synthetic fixtures are also possible, but only with explicit authorization covering the exact use and retention.

Raw runtime traces and access profiles need separate handling from ordinary test fixtures. In particular, `access.json` can expose title-relative paths, offsets, frequencies, and timing patterns, while `access.txt` can contain raw process addresses. Keep those profiles local by default; do not register them as transferable payloads unless a separate sanitization and authorization decision explicitly covers their contents and destination.

The receiver's verified output is an input to the consuming project's test job, not proof that the port passed. VIctory, OpenEra and SixEra must each select the intended candidate revision, run their own tests, compare against the appropriate baseline, and publish only approved sanitized results or separately authorized ciphertext. Do not execute unreviewed pull-request code while restricted plaintext is present.

For VIctory, SixEra, and OpenEra, the objective is to test and compare implementations against the same user-authorized real title data while keeping the data confidential and narrowly scoped. This broker only supplies authorized inputs; it does not measure correctness, collect benchmark timings, rank candidate implementations, or decide a winner. Synthetic fixtures remain the default for hermetic CI. Real-title inputs may be used by a protected job only after the consuming repository's policy explicitly permits that use and the exact source/data class, test purpose, destination, runner/workflow identity, decryption path, and retention are authorized. Keep raw system-wide traces and access profiles local by default; a separately approved sanitized or encrypted copy is required for remote analysis.

## Encrypted artifact and cache persistence

The default receiver path is a live encrypted broker transfer, not a persistent artifact/cache service. A future cross-job or post-run handoff may use GitHub Actions artifacts, caches, or another object store for **ciphertext only**. Sensitive payload bytes may be retained there when the payload is authenticated-encrypted before the storage boundary, the decryption key is kept separate, and the exact storage destination, permitted readers, purpose, and retention/expiry are approved. This applies to initial uploads, cache saves, restores, promotions, and post-job snapshots.

Required controls for any persistent ciphertext path:

- Use the existing vetted authenticated-encryption format or another reviewed AEAD format. Bind payload ID, purpose, source identity, destination, workflow/job identity, expiry, and object version into authenticated metadata; minimize or separately protect that metadata because filenames, sizes and timestamps can still disclose behavior.
- Never place an unwrapped key, OIDC token, Wormhole code, private URL, or other credential in the same artifact/cache as the ciphertext. Release the key only to the exact trusted workflow/job through a separate authenticated, short-lived authorization channel.
- A cache key is not an authorization mechanism. Scope restore permissions narrowly, use immutable/versioned ciphertext object names, reject untrusted cache writers, and never restore plaintext into a job that can execute unreviewed pull-request code.
- Set an explicit maximum retention and expiry, include cache/artifact deletion in lifecycle handling, and record that ordinary storage deletion is best effort. Encryption protects stored bytes but does not remove metadata leakage or authorize the underlying copying/use.
- On restore, verify the ciphertext hash and authenticated metadata before decryption; decrypt only into the consuming job's private temporary directory. Ensure post-job cache-save behavior cannot capture the decrypted directory.

No artifact/cache persistence adapter is currently implemented by this repository. The existing Magic Wormhole flow transfers ciphertext, decrypts to the receiver's private output directory, and this workflow now removes that plaintext directory with an unconditional cleanup step. Do not treat that cleanup as secure erasure.

## Why Magic Wormhole

Use the upstream `magic-wormhole` Python implementation:

- The peers establish a shared secret using the Wormhole code and PAKE protocol. The mailbox server relays encrypted rendezvous/control messages; it does not learn the shared secret.
- Bulk files use the Transit protocol. The upstream library supports direct peer-to-peer connections and relays, but this adapter disables direct listening and rejects peer-supplied direct-tcp/tor-tcp hints. It connects only through the Transit relay configured locally on both endpoints. Peer-supplied relay hints are filtered against that locally configured endpoint; a mismatched relay is rejected.
- Transit records use authenticated encryption and provide confidentiality, integrity, and ordering. The configured transit relay can observe connection metadata and terminate a connection, but cannot read or silently modify the payload records. Relay-only mode gives up the fastest direct path in exchange for preventing an authenticated peer from directing the local broker to arbitrary IP addresses and ports.
- Wormhole codes are single-use rendezvous credentials. The receiver can allocate a code first (`receive --allocate`); the sender joins it with `send --code`.
- The documented default code is two words (16 bits of entropy). Automation must request a longer code via the library's `allocate_code(length=...)` API; the implementation allocates eight words and pins the upstream version.

References: upstream [protocol/API introduction](https://magic-wormhole.readthedocs.io/en/latest/introduction.html), [Transit protocol](https://magic-wormhole.readthedocs.io/en/latest/transit.html), [file-transfer protocol](https://magic-wormhole.readthedocs.io/en/latest/file-transfer-protocol.html), [CLI details](https://magic-wormhole.readthedocs.io/en/latest/using-the-cli.html), and [source repository](https://github.com/magic-wormhole/magic-wormhole).

**Important distinction:** Magic Wormhole does not produce an HTTP download URL or host a persistent file for later download. It creates a short-lived code-based session between two live endpoints. Do not describe a Wormhole code as a URL or claim it has an object-store URL TTL.

## Data-plane flow

1. **Runner requests a named payload.** The protected GitHub Actions job obtains an OIDC token, creates a fresh ephemeral response keypair, and sends an encrypted control request containing only the registered payload ID, a random request ID, the OIDC token, and the runner public key. The HTTP tunnel sees only sealed control ciphertext.
2. **Local broker authorizes the request.** The broker decrypts the control envelope, validates GitHub's OIDC signature, issuer, audience, and claims, checks the immutable repository and exact workflow/ref/environment/event/actor allowlists, and enforces one request per workflow run attempt. It resolves the payload ID through the private local registry; CI cannot supply arbitrary paths or URLs.
3. **Broker creates a one-time session.** The local broker starts a Magic Wormhole sender, allocates an eight-word code, and returns that code sealed to the runner's ephemeral public key. The short code lease defaults to five minutes and has a hard maximum of ten minutes. No payload has been built or transferred yet.
4. **Runner redeems the code.** The runner decrypts the code in memory and joins the broker's Wormhole session. Both peers wait for the Wormhole verifier to complete. The mailbox server relays only encrypted rendezvous messages.
5. **Broker stages and file-encrypts after peer verification.** The broker builds a bounded ZIP from the registry's explicit source file list, checking path safety, symlink/race conditions, configured source hashes, file count, total bytes, and source mutation. It then derives a distinct per-payload key from the verified Wormhole session, encrypts the whole ZIP into a ciphertext-only staging file, and authenticates the manifest. This completes before any payload bytes are sent to Transit.
6. **Transfer ciphertext over Transit.** The peers exchange Transit hints in Wormhole control messages, derive a purpose-separated Transit key, and stream the encrypted bundle. Transit provides an independent authenticated-encryption layer, backpressure, and a direct-connect-then-relay connection strategy. A Transit relay sees endpoint/traffic metadata but cannot read the payload.
7. **Runner verifies and decrypts.** The runner checks ciphertext size and SHA-256, decrypts with the independently derived per-payload key into a separate mode-0600 temporary file, authenticates every ChaCha20-Poly1305 chunk and the manifest, and verifies plaintext size and SHA-256. It atomically publishes the ZIP only after complete verification. The sender requires an acknowledgement matching the ciphertext digest and size.
8. **Cleanup.** The broker deletes the local plaintext ZIP and ciphertext staging files after success, failure, cancellation, or timeout. It also removes stale matching stage files on the next startup after a broker crash. The runner removes partial ciphertext/plaintext on failure; the verified output remains in its ephemeral workspace for the job to consume and is removed with that runner. Cleanup is best-effort and must report failures honestly.

## Local broker and encrypted control plane

Run the source-side broker on the machine that holds the approved files. It binds only to loopback (default `127.0.0.1:8765`). To make it reachable by hosted CI, expose that one endpoint through an HTTPS reverse tunnel or authenticated ingress of your choice. The tunnel is only the request/control path; bulk payload bytes never pass through it.

The tunnel must not learn the OIDC token or Wormhole code. The control channel uses libsodium sealed boxes end to end:

1. **Create the broker keypair locally.** Run `repack-upload keygen --private-key /secure/path/broker-control.key`. The private key is created with mode `0600` and stays on the source machine. Add the printed public key as the non-secret GitHub Actions repository variable `REPACK_UPLOAD_BROKER_PUBLIC_KEY`. Also set `REPACK_UPLOAD_BROKER_URL` to the broker's HTTPS tunnel URL.
2. **Configure the local broker.** Copy `broker-config.example.json` to a private local configuration file, set `control_private_key_path`, relay endpoints, local registry path, staging directory, GitHub repository/owner IDs, exact workflow identity, protected ref, event allowlist, actor allowlist, and required environment. Keep the file and key out of Git. Replace the `workflow_shas` example placeholder with the exact reviewed 40-character commit SHA for the protected workflow; the broker fails closed if the list is empty or malformed.
3. **Register payloads locally.** Copy `payload-registry.example.json` to the configured private registry. Each payload ID maps to an explicit list of files under a configured source root. The registry requires an explicit approval record, data class, purpose, approval reference, repository/workflow binding, permission for encrypted CI transfer, retention period, file-count limit, and byte limit. The runner can request only a registered payload ID; it cannot submit a path or arbitrary URL.
4. **Start the broker and tunnel.** Run `repack-upload broker --config /secure/path/broker-config.json`. The broker starts its loopback HTTP endpoint, launches the configured tunnel command when `tunnel.command` is non-empty, and checks `tunnel.public_url/healthz` before declaring startup complete. The command is an argv array (no shell); tunnel credentials should be supplied through the local process environment or the tunnel client's own protected credential store. For a named Cloudflare Tunnel, one possible command is `["cloudflared", "tunnel", "run", "repack-upload"]`; its local cloudflared config must route the configured hostname to `http://127.0.0.1:8765`, and its credential must be provisioned outside this repository. Other reverse-tunnel clients can use the same command interface. When the command is empty, run a separately managed tunnel that forwards the configured HTTPS hostname to `http://127.0.0.1:8765`. The broker refuses non-loopback bind addresses; the tunnel is responsible for TLS termination and public ingress.
5. **Runner creates an authenticated request.** The protected GitHub Actions job obtains an OIDC token with audience `repack-upload-broker`, generates a fresh ephemeral response keypair, and encrypts the complete request (payload ID, random request ID, OIDC token, and ephemeral public key) to the broker public key. The tunnel sees only the sealed request ciphertext.
6. **Broker validates and stages.** The broker decrypts the control envelope locally, validates the GitHub issuer, audience, signature and claims, checks the registry authorization against the workflow identity, builds a bounded ZIP bundle, and allocates an eight-word Magic Wormhole code. It seals the complete response—including code, payload and transfer IDs, deadlines, and size ceiling—to the runner's ephemeral public key. The tunnel sees only the encrypted response envelope.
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
- a non-empty exact allowlist of reviewed `workflow_sha` commit IDs. The broker refuses to start with an empty or malformed list; update the local config whenever the protected workflow revision changes.

Configure required reviewers for the `payload-access` environment and protect `main`. Configure the repository variables `REPACK_UPLOAD_BROKER_URL` and `REPACK_UPLOAD_BROKER_PUBLIC_KEY`. The public key is not a secret; the private key remains local.

The workflow grants `contents: read` at workflow scope and grants `id-token: write` only to the dedicated receiver job; it needs no PAT, GitHub App private key, repository write permission, Actions secret, or cloud-storage credential. Deny fork pull requests, Dependabot events, `pull_request_target`, and unreviewed refs. Do not execute untrusted candidate code while decrypted plaintext is present.

The broker is intentionally single-transfer-at-a-time at first. It rejects duplicate run attempts and keeps two deadlines: a one-time code redemption lease (default 5 minutes, hard maximum 10 minutes) and a transfer deadline (default 1 hour, hard maximum 2 hours), both capped by the registry's authorized retention. A restart kills active sessions; the same run attempt cannot replay its request, and a new workflow attempt must allocate a new code.

This design requires the local broker and tunnel to be online when a workflow requests a payload. If they are unavailable, the request fails closed; no payload is uploaded to a fallback store.

## Expiry and reliability

Magic Wormhole codes are single-use, but the public mailbox service's cleanup interval is not a per-transfer expiry policy. The mailbox-server operations documentation describes pruning inactive channels after roughly ten minutes by default. Therefore:

- enforce an application-level code-redemption deadline (default 5 minutes, hard maximum 10 minutes);
- separately enforce an overall transfer deadline (default 1 hour, hard maximum 2 hours);
- close the peer sessions and delete the local staging state on timeout;
- never reuse a code after success, cancellation, or uncertain transfer outcome;
- retry from the beginning with a new GitHub workflow run attempt and a new Wormhole session/code; no chunk-resume protocol is currently implemented.

The upstream project says its public mailbox/transit relays are provided on a best-effort basis and does not guarantee their performance or uptime. Keep both endpoints configurable and support a self-hosted mailbox relay and Transit relay. Both peers must use the same mailbox relay and the same configured Transit relay. The protected workflow exposes both relay settings as repository variables so a self-hosted relay can be selected without editing workflow code. Validate the relay path, timeout, and relay failure/recovery; direct TCP is intentionally disabled in this adapter.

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
- Do not publish real payloads or partial transfers as plaintext. Authenticated ciphertext may be retained as an artifact/cache only under the separate persistence rules above. Never store plaintext stages, unwrapped keys, Wormhole codes, or broker credentials in artifacts, caches, logs, or workflow outputs.

## CI test strategy

The CI suite should remain hermetic, but its fixtures do not have to be synthetic. Non-synthetic fixtures are permitted when their exact data class, purpose, source, destination, trusted runner/workflow identity, and retention are explicitly authorized and recorded. Plaintext private payloads stay outside the public repository, caches, logs, and workflow artifacts. Protected integration jobs receive them through the local broker and encrypted Magic Wormhole transfer. A separate, explicitly authorized persistence path may retain only authenticated ciphertext in artifacts/caches, with keys released separately to trusted jobs.

Test coverage must include:
- eight-word code allocation, wrong code, code reuse, code expiry, separate transfer expiry, and code redaction;
- OIDC claim allow/deny matrix, payload ID/repository/workflow binding, request replay, sealed control-envelope tampering, and run-attempt mismatch;
- configured-relay-only enforcement and rejection of peer-supplied direct/alternate relay hints;
- corrupted/truncated/reordered records, exact length/hash mismatch, and receiver acknowledgement failure;
- receiver cancellation, sender disappearance, connection interruption, whole-transfer retry with a new code, and timeout enforcement;
- path traversal/symlink/reparse/TOCTOU selection, maximum file/byte quotas, atomic publication, and cleanup failures;
- no plaintext payload bytes, unwrapped keys, Wormhole codes, or credentials in artifacts, caches, workflow outputs, or logs; ciphertext-only retention must meet the separate authorization and expiry gate.

Do not depend on the upstream public relays in ordinary CI tests. Use a local test mailbox server and Transit relay where practical, or mocked adapters for unit tests. A protected live-transfer test must verify both the broker and hosted runner.

## Implementation status

Implemented foundation:
- Python package and exact Magic Wormhole runtime pin (`magic-wormhole==0.25.0`);
- chunked file-level AEAD encryption/decryption primitive and per-transfer Wormhole-derived key;
- deterministic ZIP bundle creation with symlink/path-traversal rejection and source-mutation checks;
- local payload registry with explicit encrypted-transfer/CI authorization and size/file limits;
- GitHub Actions OIDC issuer/audience/signature/claim validation;
- sealed-box control envelopes for the full request and response, hiding the OIDC token, one-time Wormhole code, payload/transfer IDs, deadlines, and transfer limits from the reverse-tunnel provider;
- loopback-only local broker HTTP endpoint and an eight-word Magic Wormhole sender/receiver adapter;
- relay-only Transit connections, with peer-supplied direct/alternate relay hints rejected against the locally configured relay;
- broker-enforced authorization expiry caps, run-attempt replay protection, private receiver output directory, and hard-link rejection;
- read-only `repack-upload preflight` for local key/config/registry/source metadata, source pins, relay/tunnel configuration, and path-component validation;
- local deployment runbook and protected workflow step that prints only the public `github.workflow_sha` value for exact local allowlisting;
- protected workflow-dispatch receiver template and ordinary CI unit/security tests.

Still requires local end-to-end validation:
- configure the private broker key, local payload registry, protected GitHub Environment, repository variables, and HTTPS tunnel;
- run a two-peer transfer against the configured mailbox and Transit relays;
- exercise expiry, cancellation, interruption, retry with a new run attempt, and process restart;
- validate the protected workflow against the repository's actual OIDC claims and branch/environment protection.

Do not report the feature as ready until both peers can complete an end-to-end encrypted transfer, the one-time control lease expires/revokes correctly, and the exact trusted workflow passes its integration checks.

## Bootstrap merge validation — 2026-12-26

The fail-closed workflow scaffold was merged to `main` at `b023b32d38d9cd93074a4ef52b7dce9516917e7b`. The post-merge unit/security workflow run [52072085342](https://github.com/HelaFaye/repack.upload/actions/runs/52072085342) completed successfully. The merge and green repository CI validate the code and test suite only; they do not demonstrate a configured GitHub Environment, real OIDC claim exchange, reverse tunnel, live Magic Wormhole session, or payload authorization.

The workflow now keeps `id-token: write` at the receiver-job level rather than granting it at workflow scope. The local workflow SHA allowlist must be updated to the actual protected workflow revision printed by the safe bootstrap dispatch before any broker URL is configured.


## Engineering validation — 2026-12-26

The current implementation pass fixed missing runtime imports in the runner control client and Magic Wormhole transfer adapter, wired the broker's ciphertext ceiling into its response, capped both deadlines at the registry authorization expiry, and ensured staging failures release the single-transfer slot. Failed transfer callbacks are consumed after recording a terminal state. The receiver now removes a published plaintext bundle if acknowledgement or Transit shutdown fails, and prepares its output directory with private permissions while rejecting a symlink.

The bundle selector also rejects hard-linked source files and checks that the link count remains stable while reading. CI covers the sealed request/response round trip, broker expiry and failure lifecycle, hard-link rejection, private receiver-directory handling, bundle/crypto integrity, and policy validation.

The complete implementation at `39ebc6dcd502dd0a1aa33dc2964b3eb078651eb4` passed the full unit/security suite on both the branch push (run `52070198469`) and PR validation (run `52070204324`). Coverage includes the sealed full-response control exchange, runner request flow, broker expiry/failure lifecycle, hard-link rejection, private receiver-directory handling, configured-relay-only enforcement, bundle/crypto integrity, and policy validation.

This remains unit/security validation—not proof of a live Magic Wormhole transfer, custom relay deployment, reverse-tunnel deployment, or the real protected GitHub OIDC claim set. Those still require a configured local broker and a two-peer end-to-end run.


### Exact workflow revision pinning

The local broker now requires a non-empty `oidc.workflow_shas` allowlist containing one or more exact 40-character lowercase workflow commit IDs. It refuses to start with an empty, malformed, or placeholder value. When the protected workflow changes, review the new revision and update the local private broker configuration before granting access again. This binds authorization to both the stable `workflow_ref` and an explicitly reviewed workflow revision.


### Local deployment preparation — 2026-12-26

Added `repack-upload preflight --config ...`, with optional `--payload-id` and `--check-tunnel`. It validates the private broker key and registry permissions, exact workflow SHA allowlist, payload authorization binding, source root and registered file metadata, file/count/byte limits, missing/malformed source pins, staging/state parents, relay syntax, and configured tunnel executable. It does not start services, hash source content, read payload bytes, or transfer data. The `--check-tunnel` option performs only an HTTPS `GET /healthz` after the tunnel is already running.

Added [the local broker deployment runbook](LOCAL-BROKER-OPERATIONS.md), covering installation, key/config preparation, registry approval, GitHub Environment protection, tunnel setup, first-transfer acceptance criteria, and rollback. The protected workflow now prints only the `github.workflow_sha` commit identifier so the operator can configure the exact local allowlist without printing or decoding an OIDC token. GitHub documents this claim as the commit SHA for the workflow file.

The preflight includes regression tests proving it does not read source bytes and rejects symlinked file/path components. The implementation at `349851a9e8763c871437a80f285da4cb428a41d5` passed the unit/security suite on both push run `52071483629` and PR run `52071487052`. The final documentation/runbook head `8adb7f8cce42754adb770e4a681fa4334ac98e62` also passed both exact-head runs: push `52071566097` and PR `52071569526`; the suite reported 78 passed.

No live transfer, tunnel deployment, or real GitHub OIDC exchange has been performed by these tests. The local private key, actual registry, source mount, tunnel credentials, GitHub Environment approval, exact workflow pin, and two-peer test remain operator-side gates.

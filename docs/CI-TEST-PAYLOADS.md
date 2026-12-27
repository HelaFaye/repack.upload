# Private CI test-payload delivery

**Status:** architecture and policy contract; runtime implementation is not present yet.

## Goal

Allow a trusted CI job to obtain an authorized test payload without committing it to this public repository, publishing it as a workflow artifact, or keeping a long-lived download credential in GitHub Actions secrets. For this transfer path, encryption is mandatory: publicly reachable URLs may serve ciphertext, never plaintext. The link and the decryption capability are separate credentials.

A payload may be non-synthetic. Non-synthetic use is an explicit, auditable exception, not a default authorization. The applicable authorization must cover encrypted upload to the selected destination and the intended CI use after decryption. This document does not grant rights to copy or distribute any particular file.

## Trust and authorization boundary

A payload registration must record all of the following before it can be staged:

- exact payload identity and content class;
- documented authority for this exact payload to be uploaded in encrypted form to the selected external storage provider and decrypted for the approved CI purpose; plaintext upload is not permitted by this workflow;
- permitted purpose, repository, workflow, destination, and retention;
- plaintext size and SHA-256, encrypted-object size and SHA-256;
- encryption-key identifier/version (never key material);
- policy decision and the person or process authorizing the registration.

Possession of a local file, including a locally installed game, is not by itself proof that the file may be copied to hosted CI or third-party storage. Where permission is unclear, deny registration. This tool must not bypass DRM, platform access controls, or third-party encryption. Its decrypt operation is for payloads encrypted by this tool or an explicitly supported, authorized envelope format.

The public GitHub repository contains code, schemas, and synthetic general-purpose fixtures only. Authorized non-synthetic payload ciphertext may live in external object storage and may be exposed through short-lived public URLs when the authorization specifically permits encrypted public hosting. Plaintext manifests and plaintext payloads remain outside public storage. Neither plaintext nor decryption material may appear in Git history, public caches, Actions artifacts, logs, or pull-request outputs.

## Proposed transfer flow

1. **Register locally.** Resolve a selected file beneath an explicitly approved root; reject path escapes, symlinks/reparse points, special files, races, and unsupported link counts. Enforce configured file and total-size limits. Evaluate the data-class and destination policy before reading bytes.
2. **Fingerprint and encrypt.** Compute plaintext SHA-256 and length. Encrypt with a vetted AEAD implementation using a fresh data-encryption key and nonce. Bind payload ID, format version, plaintext digest, and policy ID as authenticated metadata. Wrap the data key with an external KMS/HSM or secret-management provider; never store the unwrapped key beside ciphertext.
3. **Upload ciphertext.** Upload only ciphertext to external object storage under an immutable content/version ID. A publicly reachable URL is allowed only for that ciphertext and only as a short-lived, narrowly scoped link; disable listing and never publish plaintext or key material. A private bucket plus presigned GET is preferred, but the protocol must also support a public endpoint when the authorization permits encrypted public hosting. Verify remote object length and ciphertext digest. Store only non-sensitive manifest fields needed for retrieval.
4. **Authenticate the runner.** A dedicated CI job requests a GitHub Actions OIDC token with a fixed audience. The broker validates signature, issuer, audience, time claims, and the configured trust policy. Authorization is based on immutable repository identity where available, plus the exact allowed workflow identity, workflow revision, protected ref/environment, event type, run ID, and run attempt. A display name or repository name alone is not sufficient.
5. **Issue an expiring download link.** The broker authorizes only a specific payload ID and immutable object digest for that run. It returns a narrowly scoped HTTPS GET URL or broker-mediated stream with a short expiry (initial target: 5 minutes, configurable within a strict maximum). The link can be externally reachable because the object is ciphertext; it is still a bearer secret and must be masked and omitted from logs, shell tracing, command arguments, workflow outputs, and artifacts. The link has no list, write, delete, or cross-payload capability.
6. **Deliver the decryption capability separately.** Do not put a data key in the URL. Prefer workload-identity-based KMS unwrap with an encryption context binding the payload and run, or have the broker return a short-lived wrapped-key envelope over the authenticated TLS channel. The object URL and key-release operation must be separately authorized.
7. **Verify and decrypt in the runner.** Download to an isolated per-job directory, verify ciphertext length and SHA-256, authenticate/decrypt, then verify plaintext length and SHA-256 before exposing the file to tests. Reject partial, tampered, expired, mismatched, or unsupported payloads. Never use a decrypted file if any check fails.
8. **Clean up.** Keep plaintext only in the job's ephemeral workspace, apply restrictive permissions, and remove it on success, failure, cancellation, and normal shutdown on a best-effort basis. Report cleanup failure without claiming secure erasure.

A provider-native presigned URL is normally reusable until its expiry. Do not call it one-time. If one-time redemption or immediate revocation is required, use a broker that streams the object after atomically consuming a lease; a redirect to a presigned URL does not provide one-time semantics. In every case, the object returned by the URL remains ciphertext only. Expiry applies to starting a new download and may not terminate a transfer already in progress.

## GitHub Actions trust policy

The payload-download job is separate from ordinary public CI and is disabled by default for pull-request events.

- Grant `id-token: write` only to the single download job; grant no broader `GITHUB_TOKEN` permissions than necessary.
- Require a protected GitHub Environment with reviewer approval for non-synthetic payloads.
- Pin trust to the repository's immutable ID, a specific workflow path and reviewed workflow revision, an allowed protected ref/environment, and explicit event types. Validate `workflow_sha`, `workflow_ref`, `repository_id`, `repository_visibility`, `ref`, `event_name`, `run_id`, and `run_attempt` as appropriate.
- Deny fork pull requests, Dependabot events, `pull_request_target`, arbitrary dispatch callers, unreviewed branches, and jobs that check out or execute untrusted code before payload authorization.
- A job that decrypts a non-synthetic payload must not execute untrusted pull-request code while the plaintext or decryption capability is present. If a candidate revision needs testing against restricted data, require explicit maintainer approval and a workflow design that does not let untrusted candidate code access the payload or network; otherwise run that test only on a trusted, reviewed revision.
- Use a separate protected environment for these jobs. Do not assume fork restrictions protect secrets from same-repository branches or compromised workflow code.

GitHub OIDC supplies short-lived workflow identity tokens; the broker must validate them and enforce its own allowlist. OIDC authentication is not, by itself, authorization for every workflow in the repository.

## Expiry and limits

Initial defaults to implement and test:

- lease lifetime: 5 minutes, with a hard configurable cap;
- one payload ID and one object version per lease;
- HTTPS GET only; no bucket listing or write scope;
- maximum payload bytes, total bytes per job, file count, active leases per run, and concurrent downloads;
- immutable object identity and digest pinning;
- server-side revocation and audit events that never contain the URL or key;
- fail closed for missing/unknown policy, incomplete identity claims, unknown workflow revisions, clock skew, digest mismatch, or storage/KMS errors.

A download that begins before a presigned URL expires may continue after the expiry time, depending on the provider. Expiry prevents a new request; it does not necessarily terminate an in-progress transfer.

## CI test strategy

The default CI suite remains synthetic and hermetic. A separate opt-in integration suite uses non-synthetic payloads only through the protected lease flow above. The integration tests must cover valid and denied workflow claims, expiry, revocation, replay behavior, object substitution, ciphertext corruption, AEAD authentication failure, plaintext digest mismatch, quota enforcement, cancellation, and cleanup failure. Test the broker and storage adapter with local fakes in ordinary CI; test the real provider only in an explicitly enabled protected environment.

Never make ordinary pull-request CI depend on private credentials or non-synthetic data.

## Provider integration still to choose

The storage and key-management adapters are not implemented. A backend must support private immutable objects, short-lived read authorization, object digest verification, and a separate key-release or unwrap path. S3-compatible storage can cover several providers, but OIDC federation and key management differ between them. Do not advertise end-to-end support until a concrete provider adapter and its trust policy have passed integration tests.

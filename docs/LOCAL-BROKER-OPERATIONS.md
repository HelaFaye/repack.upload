# Local broker deployment and first-transfer runbook

**Status:** The fail-closed bootstrap scaffold is merged on `main` at `b023b32d38d9cd93074a4ef52b7dce9516917e7b`. The current `main` head is [`e5346a3ae25d1c78530e44d8c0642a1e12213e26`](https://github.com/HelaFaye/repack.upload/commit/e5346a3ae25d1c78530e44d8c0642a1e12213e26); post-merge unit/security CI run [#53269964767](https://github.com/HelaFaye/repack.upload/actions/runs/53269964767) passed on Ubuntu and Windows. No protected receiver `workflow_dispatch` or live transfer is recorded. CI validates the repository test suite only; it does not authorize a payload or establish that GitHub Environment protection, local broker configuration, a reverse tunnel, or a live transfer has been configured or tested.

The broker runs on the machine that holds the registered source files. It listens on loopback; the HTTPS reverse tunnel carries sealed control envelopes only. The payload data plane uses Magic Wormhole Transit with file-level authenticated encryption applied before Transit. Transit is configured relay-only to prevent a peer from selecting arbitrary network destinations.

## Deployment phases

| Phase | Result | Gate |
|---|---|---|
| 1. Install | Pinned Python package and local directories | No payload enabled |
| 2. Key/config | Private broker key, local config and registry | Exact workflow SHA pin required |
| 3. Preflight | Key, registry, source metadata, permissions, relay and tunnel executable checks | No payload bytes read |
| 4. Protect GitHub | Environment review, branch protection and environment variables | No workflow run can retrieve data without approval |
| 5. Start broker | Loopback API and configured tunnel | Health endpoint returns 204 |
| 6. First transfer | One registered, explicitly approved payload | Run only after all prior gates |
| 7. Reliability tests | Expiry, cancellation, interruption, restart and cleanup | Keep payload disabled until all acceptance tests pass |

## Current repository and deployment status

The bootstrap workflow scaffold is merged on `main` at `b023b32d38d9cd93074a4ef52b7dce9516917e7b`. The current `main` head is [`e5346a3ae25d1c78530e44d8c0642a1e12213e26`](https://github.com/HelaFaye/repack.upload/commit/e5346a3ae25d1c78530e44d8c0642a1e12213e26); post-merge unit/security run [#53269964767](https://github.com/HelaFaye/repack.upload/actions/runs/53269964767) passed on both Ubuntu and Windows. No `workflow_dispatch` run is recorded for the current main head, and no live transfer is claimed. These CI results validate the unit/security suite only.

The operator-side gates remain open until independently completed: create and protect `payload-access`; verify branch protection; create the local private key and registry; obtain and configure the exact workflow SHA pin; install and preflight the broker; configure and verify the HTTPS tunnel and matching Wormhole relays; then perform the protected two-peer transfer and reliability tests. Do not infer that any of these settings exist from repository CI.

## 1. Install on the source machine

Use the user account that owns or can read the approved source directory. Do not run the broker as root. Keep the checkout and virtual environment on a trusted local filesystem, not inside the source payload directory.

Example:

```bash
REPO="$HOME/src/repack.upload"
VENV="$HOME/.local/share/repack-upload/venv"
CONFIG_DIR="$HOME/.config/repack-upload"
STATE_DIR="$HOME/.local/state/repack-upload"
STAGE_DIR="$HOME/.cache/repack-upload/staging"

python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install --upgrade pip
"$VENV/bin/python" -m pip install "$REPO"

install -d -m 700 "$CONFIG_DIR" "$STATE_DIR" "$STAGE_DIR"
```

Use the exact reviewed repository revision intended for deployment. Record its commit locally. Do not install from an unreviewed working tree.

## 2. Generate the broker control key

```bash
"$VENV/bin/repack-upload" keygen \
  --private-key "$CONFIG_DIR/broker-control.key"
chmod 600 "$CONFIG_DIR/broker-control.key"
```

The command prints the **public** key. Put that value in the protected GitHub Environment variable `REPACK_UPLOAD_BROKER_PUBLIC_KEY`. Keep the private key on the source machine; do not copy it into GitHub, the tunnel service, shell history, or CI.

## 3. Create the private broker config

Copy the example outside the repository:

```bash
install -m 600 "$REPO/broker-config.example.json" "$CONFIG_DIR/broker-config.json"
```

Edit the copy only. Set:

- `control_private_key_path` to the private key above.
- `state_path` under `$STATE_DIR`.
- `registry_path` to the private registry created in the next step.
- `staging_directory` to `$STAGE_DIR`.
- `tunnel.public_url` to the HTTPS hostname exposed by the reverse tunnel.
- `tunnel.command` to an argv array if the broker should supervise the tunnel. For example, a managed Cloudflare Tunnel may use `["cloudflared", "tunnel", "run", "repack-upload"]` after the local cloudflared configuration has been set up to route the hostname to `http://127.0.0.1:8765`. Leave the command empty only when a separately managed tunnel is already running.
- Keep the mailbox and Transit relays identical to the values supplied to the hosted runner. For a self-hosted relay, configure both peers with the same relay endpoints.

The OIDC identity policy must remain narrowly bound to this repository, owner, exact workflow path, `refs/heads/main`, `workflow_dispatch`, the intended actor ID, and the `payload-access` environment. The current example repository and owner IDs are already populated.

### Pin the workflow SHA

GitHub's OIDC `workflow_sha` claim identifies the commit SHA for the workflow file. The broker requires one or more exact 40-character lowercase values and fails closed on an empty or malformed list. See the [GitHub OIDC claim reference](https://docs.github.com/en/actions/reference/security/oidc).

GitHub requires a `workflow_dispatch` workflow file to exist on the default branch before that event can run. It also creates an Environment automatically when a workflow references a missing Environment, but that automatically created Environment has no protection rules. Configure the `payload-access` Environment and its branch/reviewer protections in Section 6 **before** the first run. See [GitHub workflow_dispatch requirements](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows) and [GitHub Environment protection rules](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments).

The fail-closed bootstrap scaffold is already merged on `main`. The remaining bootstrap sequence is deliberately ordered so that publishing the workflow does not itself grant access to local files:

1. Create and protect the `payload-access` Environment before any dispatch. Add required reviewers, restrict deployment branches to `main`, and retain reviewed branch protection on `main`.
2. Keep `REPACK_UPLOAD_BROKER_URL` unset. Keep every private registry entry unapproved (`approved: false`), and do not start the broker or tunnel.
3. Dispatch **Request protected test payload** on `main` using a harmless placeholder payload ID, then approve the Environment job. The **Identify protected workflow revision** step prints only `github.workflow_sha`. The next step exits because the broker URL is unset, before invoking the receiver client. No OIDC token is requested by the application, no broker request is sent, and no payload is transferred.
4. Put the printed workflow SHA into the local config's `oidc.workflow_shas` list and run preflight. The SHA must come from the protected workflow revision actually dispatched; do not pin a PR head or guess another commit.
5. Only after the private key, local registry, relay/tunnel, Environment protection, and preflight are ready should you add `REPACK_UPLOAD_BROKER_URL` and the other Environment variables. Approve one exact payload only after its source, data class, purpose, destination, CI use, and retention are authorized.

The workflow grants `id-token: write` only to the dedicated receiver job. That permission allows the job to request an OIDC token; it does not cause a token to be issued automatically. If the protected workflow file changes later, review the new workflow revision and update the private broker allowlist before enabling access again.

## 4. Create the private payload registry

Keep the registry outside the Git checkout:

```bash
install -m 600 "$REPO/payload-registry.example.json" "$CONFIG_DIR/payload-registry.json"
chmod 600 "$CONFIG_DIR/payload-registry.json"
```

Set `source_root` to the actual approved root directory. For each payload:

- Use a stable, non-sensitive payload ID; CI requests IDs, never paths.
- Record the actual data class, specific CI purpose, and human approval reference.
- Set `approved: true` only after separately confirming permission for the exact source material, destination repository/workflow, hosted runner, encrypted transfer, CI use, and retention.
- Set `repository_id` and `workflow_ref` to the exact broker OIDC policy values.
- Enumerate exact relative source paths and archive paths. Do not register a whole game directory or an unrestricted recursive tree.
- Prefer an expected SHA-256 for every registered file. The preflight warns where a hash is absent; bundle creation still computes and records the actual digest, but an unpinned registry does not assert which exact content was approved.
- Set conservative `max_files`, `max_total_bytes`, and `retention_seconds`. A payload's optional absolute `expires_at` must also be current.

Do not enable proprietary or access-controlled material solely because a copy is present locally or because it can be encrypted. Authorization must cover the specific transfer and CI use.

## 5. Run the local preflight

First validate the deployment without selecting a payload:

```bash
"$VENV/bin/repack-upload" preflight \
  --config "$CONFIG_DIR/broker-config.json"
```

Then validate one explicitly approved registration:

```bash
"$VENV/bin/repack-upload" preflight \
  --config "$CONFIG_DIR/broker-config.json" \
  --payload-id "YOUR_REGISTERED_PAYLOAD_ID"
```

The preflight checks:
- broker config schema and exact workflow SHA pins;
- private key existence, format and permissions;
- private registry schema and permissions;
- source root, individual registered file types, symlink/hard-link rejection, file count, and aggregate source size;
- expected SHA-256 presence and syntax, without computing hashes;
- staging/state writable parents;
- mailbox and Transit endpoint syntax;
- configured tunnel executable.

It does **not** start services, contact relays, hash files, read source bytes, or transfer anything. A missing expected source hash is a warning, not an authorization bypass. A payload that is not explicitly approved fails when selected by ID.

After the tunnel is running, check its public HTTPS health endpoint:

```bash
"$VENV/bin/repack-upload" preflight \
  --config "$CONFIG_DIR/broker-config.json" \
  --payload-id "YOUR_REGISTERED_PAYLOAD_ID" \
  --check-tunnel
```

## 6. Configure GitHub protection

Configure the `payload-access` Environment in repository settings:

- create this Environment before any workflow run; do not rely on GitHub's automatic Environment creation;
- add required reviewers;
- restrict deployment branches to `main`;
- retain branch protection for `main` and require reviewed changes;
- do not allow pull-request or untrusted-branch workflows to access this environment.

Prefer enabling **Prevent self-review** when a separate trusted reviewer is available. With self-review prevention enabled, the person who triggered the workflow cannot approve that run; arrange an independent reviewer before enabling this control. If only one account is available, record that limitation rather than assuming the approval is independent.

Set these as **Environment variables** scoped to `payload-access`, not as secrets:

| Variable | Value |
|---|---|
| `REPACK_UPLOAD_BROKER_URL` | Public HTTPS control endpoint |
| `REPACK_UPLOAD_BROKER_PUBLIC_KEY` | Broker public Curve25519 key |
| `REPACK_UPLOAD_MAILBOX_RELAY` | Same WSS mailbox relay used by broker |
| `REPACK_UPLOAD_TRANSIT_RELAY` | Same TCP Transit relay used by broker |

The private broker key, OIDC token, Wormhole code, per-transfer encryption key, and plaintext payloads do not belong in GitHub variables, logs, or workflow artifacts/caches. Ciphertext-only retention is permitted only under the separately authorized encrypted-persistence rules in `CI-TEST-PAYLOADS.md`; keep its key separate and short-lived. The workflow requests `id-token: write` only for the receiver job; GitHub documents this permission as the required capability to request an OIDC token, not as repository write access. See the [OIDC workflow permission reference](https://docs.github.com/en/actions/reference/security/oidc).

## 7. Start the broker and check health

With a supervised tunnel configured:

```bash
"$VENV/bin/repack-upload" broker \
  --config "$CONFIG_DIR/broker-config.json"
```

Keep it running under a user-level service manager or a dedicated unprivileged service account with read access only to the approved source root and write access only to the staging/state directories. Configure the tunnel credential store separately from the broker config. Do not expose the broker listener itself beyond loopback.

If the tunnel is externally managed, start it separately first, then start the broker. Check the public health endpoint with the preflight `--check-tunnel` option. A successful health check proves only that the control endpoint is reachable; it does not prove OIDC authorization or a file transfer.

## 8. First transfer and acceptance criteria

Use one small, explicitly approved registered payload and dispatch **Request protected test payload** on `main`. The first run should only receive and verify the bundle; do not execute untrusted code or treat received data as safe merely because it authenticated.

Accept the first run only when all of the following are evidenced:

1. The protected Environment approval was required and recorded.
2. The broker accepted the actual GitHub OIDC issuer, audience, environment, workflow ref, workflow SHA, actor, repository and run attempt.
3. The request was accepted exactly once; replays and unauthorized payload IDs fail closed.
4. Both peers completed the eight-word Wormhole code/verifier exchange.
5. Only the configured Transit relay was used; peer-supplied direct/alternate hints were rejected.
6. The receiver verified ciphertext size/digest, every AEAD chunk, authenticated manifest, and plaintext digest/size.
7. The sender received a matching ciphertext acknowledgement.
8. Broker plaintext and ciphertext staging files were removed, or any cleanup failure was explicitly reported.
9. The runner workspace contains the verified plaintext output only for the consuming job. The protected workflow removes `$RUNNER_TEMP/repack-upload` in an `if: always()` cleanup step. The current workflow does not persist ciphertext artifacts/caches; any future persistence path must be ciphertext-only and must not capture this decrypted directory.

Then test code expiry, overall transfer expiry, cancellation, receiver disappearance, interruption, restart cleanup, same-run replay rejection, and retry using a new workflow run attempt and a new Wormhole code. The broker permits one active transfer at a time.

## Stop / rollback

Cancel the workflow run if the test has not begun transferring. Stop the broker and tunnel, set the payload's `approved` field to `false`, and preserve logs only after checking they contain no sensitive paths or tokens. Revoke the relevant GitHub Environment authorization/variables if the broker host or private key is suspected compromised. Rotate the broker key with a new keypair and update the environment public key. Never claim secure deletion from ordinary storage; verify best-effort cleanup and disclose any residuals.

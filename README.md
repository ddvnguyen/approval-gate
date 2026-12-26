# Approval Gate

Go + SQLite Approval Gate API + static PWA for passkey (WebAuthn) + Web Push approval of agent requests.

## Endpoints

- `POST /api/requests` (per-agent bearer token) — create a request.
- `POST /api/requests/:id/challenge` (Owner session) — payload-bound WebAuthn challenge.
- `POST /api/requests/:id/verify` (Owner session) — verify assertion; marks approved.
- `GET /api/requests/:id/status` (per-agent bearer + `X-Agent-ID`) — status + vault sync state for the requesting agent.
- `POST /api/test-push` (Owner session) — send a test push.

## Challenge binding

`base64url(SHA256(requestId | agentId | targetHost | scope | ttl | nonce | vaultPayloadDigest))`, `rpID: approve.ddvnguyen.com`, `userVerification: required`, single-use, 5-min expiry. `vaultPayloadDigest` is the hex SHA-256 of `message | json(services) | keyNames` for vault requests (services hashed as the same JSON objects the vault receives; keyNames comma-joined — key names only, never values; empty for plain ones): editing the vault payload changes the challenge the owner signs.

## Agent Vault (Infisical) verified endpoint contract

Pinned image: `infisical/agent-vault@sha256:d09894c86c9b8df64ea37442ace9907dcdf82dabd2730b78b9e0c4c5e070e79a` (port 14321).

1. Create proposal: `POST /v1/proposals` (agent session token + `X-Vault` header) body `{message, services:[{action, name, host, auth:{type, token}}], credentials:[{key, description, action:"set"}]}` → `{id, status:"pending", approval_url:".../approve/{id}?token=av_appr_..."}`. Services are objects, not strings; `auth.token` is a credential key reference (the name of a key supplied at approve time), never a literal secret, and the `set` action requires an auth block. `id` is a JSON integer.
2. Get proposal: `GET /v1/proposals/{id}`.
3. Approve (headless, owner session): `POST /v1/admin/proposals/{id}/approve` body `{vault, credentials:{KEY:"value"}}` → `{id, status:"applied"}`.
4. Reject: `POST /v1/admin/proposals/{id}/reject` body `{vault, reason}`.
5. Token-based browser approval: `GET /approve/{id}?token=av_appr_...`.

## Agent Vault integration (gate side)

Optional: set `AGENT_VAULT_TOKEN` to enable; when unset, a `vault` object in a request body is ignored and the gate behaves exactly as before.

| Env var | Default | Purpose |
| --- | --- | --- |
| `AGENT_VAULT_URL` | `http://10.10.10.20:14321` | vault base URL (internal Agent Vault endpoint) |
| `AGENT_VAULT_TOKEN` | — (unset → integration off) | agent token for `POST /v1/proposals` |
| `AGENT_VAULT_OWNER_TOKEN` | — (unset → headless approve/reject fail) | dedicated vault owner token for the admin approve/reject API — NOT the gate's `OWNER_SESSION_TOKEN` |
| `VAULT_HEADER_VALUE` | `default` | value of the `X-Vault` header |

Flow:

1. `POST /api/requests` accepts an optional `vault` object `{message, services:[{action, name, host, auth:{type, token}}], credentials:[{key, value, description}]}`. The gate creates a matching vault proposal (only key/description travel in the proposal; values stay out of it) and the 201 response adds `vaultProposalId` (JSON integer) and `vaultStatus:"pending"`. If the vault call or the row update fails, the request row is dropped and the API answers 502 — no orphan requests.
2. On owner passkey approval (`/verify`) the gate applies the stored credential values headlessly through the vault admin API (bearer: `AGENT_VAULT_OWNER_TOKEN`). `vaultStatus` becomes `approved`, or `error` when the apply fails — the local approval decision stands either way.
3. Agents poll `GET /api/requests/:id/status` (`X-Agent-ID` must match the request's `agentId`) for `status` and `vaultStatus`.

Credential values travel agent → gate → vault but are held in memory only (keyed by request ID), never written to SQLite and never logged. A gate restart loses them: stuck `vault_status='pending'` rows are swept to `'error'` at startup, and a runtime sweeper (once a minute) drops held values whose request row is gone or whose TTL passed, flipping expired `pending` rows to `'error'` — only the dropped count is ever logged.

Known limitations: all agents share one bearer token, so the `X-Agent-ID` check on the status endpoint is a convention, not strong authorization. There is no reject flow yet — proposals for requests that are never approved are left for the vault to expire on its own.

Live-run note: `http://10.10.10.20:14321` is an internal endpoint reachable only from hosts on that network (e.g. `ctrl-ops`); agent sandboxes cannot reach it, so the end-to-end run (create proposal → passkey approve → proposal `applied`) must be executed from such a host. The lifetime of the `AGENT_VAULT_OWNER_TOKEN` owner session (`av_sess_…`) is unverified until checked against the live vault — rotate it before it expires.

## Push payload

Web Push payload is `<2 KB` (metadata + requestId only — never secrets or `av_appr_...` links).

## Audit logs

Structured JSON (`request_id`, `agent_id`, `proposal_id`, `target_host`, `scope`, `ttl`, `verified`, `approved_by_device`, `timestamp`) to stdout/Loki.

## Run

```sh
AGENT_BEARER_TOKEN=... OWNER_SESSION_TOKEN=... RP_ID=approve.ddvnguyen.com \
  VAPID_PUBLIC_KEY=... VAPID_PRIVATE_KEY=... ./approval-gate
```

Agent Vault integration is optional: set `AGENT_VAULT_TOKEN` and `AGENT_VAULT_OWNER_TOKEN` (plus `AGENT_VAULT_URL` / `VAULT_HEADER_VALUE` when defaults differ) to enable it — see [Agent Vault integration (gate side)](#agent-vault-integration-gate-side).

## Tests

```sh
go test ./...
```

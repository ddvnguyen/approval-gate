# Approval Gate

Go + SQLite Approval Gate API + static PWA for passkey (WebAuthn) + Web Push approval of agent requests.

## Endpoints

- `POST /api/requests` (per-agent bearer token) — create a request.
- `POST /api/requests/:id/challenge` (Owner session) — payload-bound WebAuthn challenge.
- `POST /api/requests/:id/verify` (Owner session) — verify assertion; marks approved.
- `POST /api/test-push` (Owner session) — send a test push.

## Challenge binding

`base64url(SHA256(requestId | agentId | targetHost | scope | ttl | nonce))`, `rpID: approve.ddvnguyen.com`, `userVerification: required`, single-use, 5-min expiry.

## Agent Vault (Infisical) verified endpoint contract

Pinned image: `infisical/agent-vault@sha256:d09894c86c9b8df64ea37442ace9907dcdf82dabd2730b78b9e0c4c5e070e79a` (port 14321).

1. Create proposal: `POST /v1/proposals` (agent session token + `X-Vault` header) body `{message, services[], credentials:[{key, description, action:"set"}]}` → `{id, status:"pending", approval_url:".../approve/{id}?token=av_appr_..."}`.
2. Get proposal: `GET /v1/proposals/{id}`.
3. Approve (headless, owner session): `POST /v1/admin/proposals/{id}/approve` body `{vault, credentials:{KEY:"value"}}` → `{id, status:"applied"}`.
4. Reject: `POST /v1/admin/proposals/{id}/reject` body `{vault, reason}`.
5. Token-based browser approval: `GET /approve/{id}?token=av_appr_...`.

## Push payload

Web Push payload is `<2 KB` (metadata + requestId only — never secrets or `av_appr_...` links).

## Audit logs

Structured JSON (`request_id`, `agent_id`, `proposal_id`, `target_host`, `scope`, `ttl`, `verified`, `approved_by_device`, `timestamp`) to stdout/Loki.

## Run

```sh
AGENT_BEARER_TOKEN=... OWNER_SESSION_TOKEN=... RP_ID=approve.ddvnguyen.com \
  VAPID_PUBLIC_KEY=... VAPID_PRIVATE_KEY=... ./approval-gate
```

## Tests

```sh
go test ./...
```
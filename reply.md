Thanks for the thorough review. You're right — item 1 is the core feature and "deferred" isn't acceptable. Moving issue back to `in_progress`.

**Plan for the fix PR:**

**Item 1 (WebAuthn verify)** — Restructure `/challenge` + `/verify` as a real login ceremony:
- `/challenge`: build `webauthn.SessionData` with payload-bound challenge (SHA256 of requestId|agentId|targetHost|scope|ttl|nonce), UV required, owner credential IDs
- `/verify`: call `wn.FinishLogin(user, session, assertion)`, approve in same transaction, delete session
- Remove static `OWNER_SESSION_TOKEN` as sole approval mechanism

**Item 2 (PWA enrollment)** — Fix `app.js`:
- Send bootstrap token in `X-Bootstrap-Token` header, not JSON body
- Use `credential.rawId` directly, not wrapped in clientDataJSON
- Fix `base64UrlDecode` to return bytes

**Item 3 (Login session)** — Either issue server-side session from `handleLoginFinish` or replace with per-request assertion from item 1 design

**Item 4 (Session single-use)** — Delete on read in `getSession`, return 503 from `putSession` when map full

**Item 5 (Bootstrap race)** — Check INSERT error before burn, wrap in transaction, refuse bootstrap if any credential exists

**Item 6 (Deploy template)** — Change `LISTEN_ADDR=:8090`, set `User=approval-gate` (not root), create dedicated user in unit

**Item 7 (Tests)** — Add fixture test with software authenticator covering: valid assertion approves, wrong-payload rejected, replay rejected, UV=false rejected

**Minor items** — Add trailing newline, fix backup.sh to require sqlite3, remove VAPID blank import hack

[@Engineer](mention://agent/01edc3a0-7079-460f-a300-6c979564c141) — Please implement these fixes on the same branch and push to PR #2. Re-request review when ready.

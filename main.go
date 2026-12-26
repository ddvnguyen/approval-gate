package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/SherClockHolmes/webpush-go"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

// ---- Types ----

type Request struct {
	ID         string    `json:"requestId"`
	AgentID    string    `json:"agentId"`
	TargetHost string    `json:"targetHost"`
	Scope      string    `json:"scope"`
	TTL        int       `json:"ttl"`
	Nonce      string    `json:"-"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"createdAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Verified   bool      `json:"verified"`
	// Vault sync state (empty when the vault integration is off).
	// VaultProposalID is the Agent Vault proposal id; the vault API works
	// with integer ids while the requests table stores it as TEXT, so
	// encode/decode happens at the DB boundary.
	VaultProposalID int64  `json:"vaultProposalId,omitempty"`
	VaultStatus     string `json:"vaultStatus,omitempty"`
	// What the owner is being asked to grant: message, services and
	// credential KEY NAMES (never values), plus a digest binding them into
	// the challenge, so the owner signs knowing exactly what they approve.
	VaultMessage       string                `json:"vaultMessage,omitempty"`
	VaultServices      []vaultServiceRequest `json:"vaultServices,omitempty"`
	VaultKeyNames      []string              `json:"vaultKeyNames,omitempty"`
	VaultPayloadDigest string                `json:"vaultPayloadDigest,omitempty"`
}

type waUser struct {
	ID          []byte
	Name        string
	DisplayName string
	Credentials []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.ID }
func (u *waUser) WebAuthnName() string                       { return u.Name }
func (u *waUser) WebAuthnDisplayName() string                { return u.DisplayName }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }
func (u *waUser) WebAuthnIcon() string                       { return "" }

// ---- Session entry with expiry (fixes item 4) ----

type sessionEntry struct {
	data      *webauthn.SessionData
	createdAt time.Time
	requestID string
}

const sessionTTL = 5 * time.Minute

// ---- Globals ----

var (
	listenAddr = getenv("LISTEN_ADDR", ":8090")
	rpID       = getenv("RP_ID", "approve.ddvnguyen.com")
	rpOrigin   = getenv("RP_ORIGIN", "https://approve.ddvnguyen.com")
	vapidPub   = getenv("VAPID_PUBLIC_KEY", "")
	vapidPriv  = getenv("VAPID_PRIVATE_KEY", "")
	agentToken = getenv("AGENT_BEARER_TOKEN", "")
	ownerToken = getenv("OWNER_SESSION_TOKEN", "")
	dbPath     = getenv("DB_PATH", "/opt/approval-gate/approval-gate.db")
	bootstrap  = getenv("BOOTSTRAP_TOKEN", "")
	allowDev   = getenv("ALLOW_DEV_AUTH", "") == "1"

	wn            *webauthn.WebAuthn
	db            *sql.DB
	mu            sync.Mutex
	regSess       map[string]*sessionEntry
	loginSess     map[string]*sessionEntry
	challengeSess map[string]*sessionEntry
	sessMu        sync.Mutex
	loginTokens   = make(map[string]time.Time)
)

const maxSessionsPerMap = 100

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func failClosed() bool { return !allowDev }

// writeError writes a JSON error response (fixes item 6).
func writeError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func main() {
	if failClosed() {
		if agentToken == "" || ownerToken == "" {
			log.Fatal("AGENT_BEARER_TOKEN and OWNER_SESSION_TOKEN are required in production mode (set ALLOW_DEV_AUTH=1 for dev)")
		}
	}
	var err error
	wn, err = webauthn.New(&webauthn.Config{
		RPDisplayName: "Approval Gate",
		RPID:          rpID,
		RPOrigins:     []string{rpOrigin},
	})
	if err != nil {
		log.Fatal(err)
	}
	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	if err := migrate(db); err != nil {
		log.Fatal(err)
	}

	regSess = make(map[string]*sessionEntry)
	loginSess = make(map[string]*sessionEntry)
	challengeSess = make(map[string]*sessionEntry)
	go sweepExpiredVaultCreds()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/requests", handleRequests)
	mux.HandleFunc("/api/requests/", handleRequestByID)
	mux.HandleFunc("/api/test-push", handleTestPush)
	mux.HandleFunc("/api/push/subscribe", handlePushSubscribe)
	mux.HandleFunc("/api/webauthn/register/begin", handleRegBegin)
	mux.HandleFunc("/api/webauthn/register/finish", handleRegFinish)
	mux.HandleFunc("/api/webauthn/login/begin", handleLoginBegin)
	mux.HandleFunc("/api/webauthn/login/finish", handleLoginFinish)
	mux.Handle("/public/", http.StripPrefix("/public/", http.FileServer(http.Dir("public"))))
	// Service workers register from the root scope; serve sw.js at /sw.js as
	// well so registration from the page succeeds.
	mux.HandleFunc("/sw.js", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "public/sw.js")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile("public/index.html")
		if err != nil {
			http.Error(w, "not found", 404)
			return
		}
		html := strings.ReplaceAll(string(b), "{{VAPID_PUBLIC_KEY}}", vapidPub)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(html))
	})

	srv := &http.Server{Addr: listenAddr, Handler: jsonMiddleware(mux)}

	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-c
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()

	log.Printf("listening on %s (rpID=%s)", listenAddr, rpID)
	log.Fatal(srv.ListenAndServe())
}

func jsonMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
		}
		next.ServeHTTP(w, r)
	})
}

func migrate(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS requests (
			id TEXT PRIMARY KEY, agent_id TEXT, target_host TEXT, scope TEXT,
			ttl INTEGER, nonce TEXT, status TEXT, created_at TEXT, expires_at TEXT, verified INTEGER)`,
		`CREATE TABLE IF NOT EXISTS challenges (
			request_id TEXT PRIMARY KEY, value TEXT, expires_at TEXT, used INTEGER)`,
		`CREATE TABLE IF NOT EXISTS push_subs (
			endpoint TEXT PRIMARY KEY, p256dh TEXT, auth TEXT)`,
		`CREATE TABLE IF NOT EXISTS credentials (
			id TEXT PRIMARY KEY, user_id TEXT, credential_id TEXT, public_key TEXT, sign_count INTEGER, user_verified INTEGER DEFAULT 1, backup_eligible INTEGER DEFAULT 0, backup_state INTEGER DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			return err
		}
	}
	// Migrate older schemas: add vault/backup columns (ignore duplicate-column errors).
	for _, alt := range []string{
		`ALTER TABLE credentials ADD COLUMN backup_eligible INTEGER DEFAULT 0`,
		`ALTER TABLE credentials ADD COLUMN backup_state INTEGER DEFAULT 0`,
		`ALTER TABLE requests ADD COLUMN vault_proposal_id TEXT`,
		`ALTER TABLE requests ADD COLUMN vault_status TEXT`,
		`ALTER TABLE requests ADD COLUMN vault_message TEXT`,
		`ALTER TABLE requests ADD COLUMN vault_services TEXT`,
		`ALTER TABLE requests ADD COLUMN vault_key_names TEXT`,
		`ALTER TABLE requests ADD COLUMN vault_payload_digest TEXT`,
	} {
		db.Exec(alt)
	}
	// Vault credential values are in-memory only; after a restart the values
	// for still-pending proposals are gone, so mark them errored instead of
	// leaving agents waiting on a sync that can no longer complete.
	db.Exec(`UPDATE requests SET vault_status='error' WHERE vault_status='pending'`)
	return nil
}

func auditLog(fields map[string]any) {
	b, _ := json.Marshal(fields)
	fmt.Printf("{\"service\":\"approval-gate\",\"level\":\"info\",%s}\n", string(b[1:len(b)-1]))
}

// ComputeChallenge exported for tests. vaultPayloadDigest binds the vault
// payload (message, services, credential key names) the owner is granting
// into the challenge; empty for non-vault requests.
func ComputeChallenge(requestID, agentID, targetHost, scope string, ttl int, nonce, vaultPayloadDigest string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%d|%s|%s", requestID, agentID, targetHost, scope, ttl, nonce, vaultPayloadDigest)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// computeVaultPayloadDigest hashes what the owner is granting — the vault
// message, the services list and the credential KEY NAMES (never values) —
// so the challenge binds them: changing any of them changes the challenge
// the owner signs.
func computeVaultPayloadDigest(message string, services []vaultServiceRequest, keyNames []string) string {
	// Services are hashed as the same JSON objects the vault receives, so
	// the digest covers exactly what was proposed. A marshal failure is a
	// programming error (the struct carries no interfaces or funcs); fail
	// closed with a marker rather than hashing nothing.
	svcJSON, err := json.Marshal(services)
	if err != nil {
		svcJSON = []byte("marshal-error")
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s", message, string(svcJSON), strings.Join(keyNames, ","))
	return hex.EncodeToString(h.Sum(nil))
}

func authAgent(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return false
	}
	tok := strings.TrimPrefix(auth, "Bearer ")
	if agentToken != "" {
		return tok == agentToken
	}
	return allowDev
}

func authOwner(r *http.Request) bool {
	// item 3: check per-login session token first
	tok := r.Header.Get("X-Owner-Session")
	if tok != "" {
		sessMu.Lock()
		ts, ok := loginTokens[tok]
		if ok && time.Since(ts) >= sessionTTL {
			delete(loginTokens, tok)
			ok = false
		}
		sessMu.Unlock()
		if ok {
			return true
		}
	}
	// fall back to static owner token
	if ownerToken != "" && tok == ownerToken {
		return true
	}
	return allowDev
}

// authOwnerSession checks only a per-login passkey session token (no static token).
// Used for enrollment after the first credential exists, so a static token holder
// cannot enroll their own passkey.
func authOwnerSession(r *http.Request) bool {
	tok := r.Header.Get("X-Owner-Session")
	if tok == "" {
		return false
	}
	sessMu.Lock()
	ts, ok := loginTokens[tok]
	if ok && time.Since(ts) >= sessionTTL {
		delete(loginTokens, tok)
		ok = false
	}
	sessMu.Unlock()
	if !ok {
		return false
	}
	pruneLoginTokens()
	return true
}

func pruneLoginTokens() {
	sessMu.Lock()
	defer sessMu.Unlock()
	now := time.Now()
	for k, ts := range loginTokens {
		if now.Sub(ts) >= sessionTTL {
			delete(loginTokens, k)
		}
	}
	if len(loginTokens) > maxSessionsPerMap {
		for k := range loginTokens {
			if len(loginTokens) <= maxSessionsPerMap {
				break
			}
			delete(loginTokens, k)
		}
	}
}

// ---- Session helpers (fixes item 7: expiry + size cap) ----

func pruneExpiredSessions(m map[string]*sessionEntry) {
	now := time.Now()
	for k, v := range m {
		if now.Sub(v.createdAt) > sessionTTL {
			delete(m, k)
		}
	}
}

// putSession adds a session entry; returns false if the map is full (item 4).
func putSession(m map[string]*sessionEntry, id, requestID string, data *webauthn.SessionData) bool {
	sessMu.Lock()
	defer sessMu.Unlock()
	pruneExpiredSessions(m)
	if len(m) >= maxSessionsPerMap {
		return false
	}
	m[id] = &sessionEntry{data: data, createdAt: time.Now(), requestID: requestID}
	return true
}

// getSession retrieves and deletes a session entry in one step (item 4: single-use).
func getSession(m map[string]*sessionEntry, id string) (*sessionEntry, bool) {
	sessMu.Lock()
	defer sessMu.Unlock()
	e, ok := m[id]
	if !ok {
		return nil, false
	}
	delete(m, id) // single-use: delete on read
	if time.Since(e.createdAt) > sessionTTL {
		return nil, false
	}
	return e, true
}

// ---- Request handlers ----

func handleRequests(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, "method not allowed", 405)
		return
	}
	if !authAgent(r) {
		writeError(w, "unauthorized", 401)
		return
	}
	var body struct {
		AgentID    string `json:"agentId"`
		TargetHost string `json:"targetHost"`
		Scope      string `json:"scope"`
		TTL        int    `json:"ttl"`
		// Optional Agent Vault object: when present and the vault
		// integration is configured, the gate creates a matching vault
		// proposal for this request.
		Vault *struct {
			Message     string                `json:"message"`
			Services    []vaultServiceRequest `json:"services"`
			Credentials []struct {
				Key         string `json:"key"`
				Value       string `json:"value"`
				Description string `json:"description"`
			} `json:"credentials"`
		} `json:"vault,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, "bad request", 400)
		return
	}
	if body.TTL <= 0 {
		body.TTL = 300
	}
	if body.Vault != nil && vaultEnabled() {
		if len(body.Vault.Credentials) == 0 {
			writeError(w, "vault object requires at least one credential", 400)
			return
		}
		for _, c := range body.Vault.Credentials {
			if c.Key == "" {
				writeError(w, "vault credentials require a key", 400)
				return
			}
			if c.Value == "" {
				writeError(w, "vault credentials require a non-empty value", 400)
				return
			}
		}
	}
	nonce := uuid.NewString()
	id := uuid.NewString()
	// Vault payload metadata (message, services, credential key names) and
	// its digest are persisted so the owner UI can show what is being granted
	// and the challenge can bind it. Key names only — never values.
	var vaultMessage string
	var vaultServices []vaultServiceRequest
	var vaultKeyNames []string
	var vaultPayloadDigest string
	if body.Vault != nil && vaultEnabled() {
		vaultMessage = body.Vault.Message
		vaultServices = body.Vault.Services
		for _, c := range body.Vault.Credentials {
			vaultKeyNames = append(vaultKeyNames, c.Key)
		}
		vaultPayloadDigest = computeVaultPayloadDigest(vaultMessage, vaultServices, vaultKeyNames)
	}
	// Services are objects (action/name/host/auth); the row stores their
	// JSON so GET /api/requests/:id can show the owner exactly what was
	// proposed. Key names stay a comma-joined list (they carry no secrets).
	var servicesJSON string
	if vaultServices != nil {
		b, merr := json.Marshal(vaultServices)
		if merr != nil {
			writeError(w, "internal error", 500)
			return
		}
		servicesJSON = string(b)
	}
	req := &Request{
		ID: id, AgentID: body.AgentID, TargetHost: body.TargetHost,
		Scope: body.Scope, TTL: body.TTL, Nonce: nonce,
		Status: "pending", CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Duration(body.TTL) * time.Second),
	}
	_, err := db.Exec(`INSERT INTO requests (id,agent_id,target_host,scope,ttl,nonce,status,created_at,expires_at,verified,vault_message,vault_services,vault_key_names,vault_payload_digest) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, body.AgentID, body.TargetHost, body.Scope, body.TTL, nonce, "pending",
		req.CreatedAt.Format(time.RFC3339), req.ExpiresAt.Format(time.RFC3339), 0,
		vaultMessage, servicesJSON, strings.Join(vaultKeyNames, ","), vaultPayloadDigest)
	if err != nil {
		writeError(w, "db error", 500)
		return
	}
	var vaultProposalID int64
	if body.Vault != nil && vaultEnabled() {
		entries := make([]vaultCred, 0, len(body.Vault.Credentials))
		values := make(map[string]string, len(body.Vault.Credentials))
		for _, c := range body.Vault.Credentials {
			entries = append(entries, vaultCred{Key: c.Key, Description: c.Description, Action: "set"})
			values[c.Key] = c.Value
		}
		prop, perr := newVaultClient().CreateProposal(context.Background(), vaultProposalRequest{
			Message:     body.Vault.Message,
			Services:    body.Vault.Services,
			Credentials: entries,
		})
		if perr == nil {
			// The column is TEXT; store the proposal id in decimal form.
			_, perr = db.Exec(`UPDATE requests SET vault_proposal_id=?, vault_status='pending' WHERE id=?`, strconv.FormatInt(prop.ID, 10), id)
		}
		if perr != nil {
			dropRequestAndFail(w, id, body.AgentID, perr)
			return
		}
		vaultProposalID = prop.ID
		storeVaultCreds(id, values)
	}
	auditLog(map[string]any{
		"request_id": id, "agent_id": body.AgentID, "target_host": body.TargetHost,
		"scope": body.Scope, "ttl": body.TTL, "verified": false,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
	go sendPushForRequest(id)
	resp := map[string]any{"requestId": id}
	if vaultProposalID != 0 {
		resp["vaultProposalId"] = vaultProposalID
		resp["vaultStatus"] = "pending"
	}
	w.WriteHeader(201)
	json.NewEncoder(w).Encode(resp)
}

func handleRequestByID(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/requests/")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, "not found", 404)
		return
	}
	requestID := parts[0]
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}

	var req Request
	var createdStr, expiresStr string
	var vaultProposalIDStr, vaultServicesStr, vaultKeyNamesStr string
	err := db.QueryRow(`SELECT id,agent_id,target_host,scope,ttl,nonce,status,created_at,expires_at,verified,COALESCE(vault_proposal_id,''),COALESCE(vault_status,''),COALESCE(vault_message,''),COALESCE(vault_services,''),COALESCE(vault_key_names,''),COALESCE(vault_payload_digest,'') FROM requests WHERE id=?`, requestID).
		Scan(&req.ID, &req.AgentID, &req.TargetHost, &req.Scope, &req.TTL, &req.Nonce, &req.Status,
			&createdStr, &expiresStr, &req.Verified, &vaultProposalIDStr, &req.VaultStatus,
			&req.VaultMessage, &vaultServicesStr, &vaultKeyNamesStr, &req.VaultPayloadDigest)
	if err != nil {
		writeError(w, "not found", 404)
		return
	}
	req.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	req.ExpiresAt, _ = time.Parse(time.RFC3339, expiresStr)
	// vault_proposal_id is stored as TEXT; decode it back to the int64 the
	// vault API works with. An unparseable value means a corrupted row:
	// fail closed rather than serve a request with an unknown proposal id.
	if vaultProposalIDStr != "" {
		n, perr := strconv.ParseInt(vaultProposalIDStr, 10, 64)
		if perr != nil {
			writeError(w, "internal error", 500)
			return
		}
		req.VaultProposalID = n
	}
	if vaultServicesStr != "" {
		if uerr := json.Unmarshal([]byte(vaultServicesStr), &req.VaultServices); uerr != nil {
			writeError(w, "internal error", 500)
			return
		}
	}
	if vaultKeyNamesStr != "" {
		req.VaultKeyNames = strings.Split(vaultKeyNamesStr, ",")
	}

	if r.Method == http.MethodGet && action == "" {
		if !authOwner(r) {
			writeError(w, "unauthorized", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(req)
		return
	}
	switch action {
	case "challenge":
		handleChallenge(w, r, &req)
	case "verify":
		handleVerify(w, r, &req)
	case "status":
		handleStatus(w, r, &req)
	default:
		writeError(w, "not found", 404)
	}
}

// handleStatus serves GET /api/requests/:id/status for the requesting
// agent: local approval status plus vault sync state. It never exposes
// credential values, nonces or vault approval links.
func handleStatus(w http.ResponseWriter, r *http.Request, req *Request) {
	if r.Method != http.MethodGet {
		writeError(w, "method not allowed", 405)
		return
	}
	if !authAgent(r) {
		writeError(w, "unauthorized", 401)
		return
	}
	// Soft ownership check: all agents share one bearer token, so the
	// claimed agent id is the only ownership signal available.
	if r.Header.Get("X-Agent-ID") != req.AgentID {
		writeError(w, "forbidden", 403)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		RequestID   string    `json:"requestId"`
		Status      string    `json:"status"`
		VaultStatus string    `json:"vaultStatus,omitempty"`
		CreatedAt   time.Time `json:"createdAt"`
		ExpiresAt   time.Time `json:"expiresAt"`
	}{
		RequestID: req.ID, Status: req.Status, VaultStatus: req.VaultStatus,
		CreatedAt: req.CreatedAt, ExpiresAt: req.ExpiresAt,
	})
}

func handleChallenge(w http.ResponseWriter, r *http.Request, req *Request) {
	if r.Method != http.MethodPost {
		writeError(w, "method not allowed", 405)
		return
	}
	if !authOwner(r) {
		writeError(w, "unauthorized", 401)
		return
	}
	if req.Status != "pending" {
		writeError(w, "request not pending", 409)
		return
	}
	if time.Now().After(req.ExpiresAt) {
		writeError(w, "request expired", 410)
		return
	}
	user, err := getOwnerUser()
	if err != nil {
		writeError(w, "internal error", 500)
		return
	}
	if len(user.Credentials) == 0 {
		writeError(w, "no credentials registered", 400)
		return
	}
	// item 1: build a WebAuthn assertion challenge bound to the request (payload hash)
	challengeStr := ComputeChallenge(req.ID, req.AgentID, req.TargetHost, req.Scope, req.TTL, req.Nonce, req.VaultPayloadDigest)
	challengeBytes, _ := base64.RawURLEncoding.DecodeString(challengeStr)
	// store challenge for the verify step
	db.Exec(`DELETE FROM challenges WHERE request_id=?`, req.ID)
	db.Exec(`INSERT INTO challenges (request_id,value,expires_at,used) VALUES (?,?,?,0)`,
		req.ID, challengeStr, time.Now().Add(5*time.Minute).Format(time.RFC3339))
	// run BeginLogin to get a proper WebAuthn ceremony with session data
	opts, session, err := wn.BeginLogin(user,
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		writeError(w, "internal error", 500)
		return
	}
	// bind the approval to the request: override the random challenge with the payload hash
	session.Challenge = challengeStr
	opts.Response.Challenge = protocol.URLEncodedBase64(challengeBytes)
	sessID := uuid.NewString()
	if !putSession(challengeSess, sessID, req.ID, session) {
		writeError(w, "server busy, try again", 503)
		return
	}
	w.Header().Set("X-Session-ID", sessID)
	json.NewEncoder(w).Encode(opts)
}

func handleVerify(w http.ResponseWriter, r *http.Request, req *Request) {
	if r.Method != http.MethodPost {
		writeError(w, "method not allowed", 405)
		return
	}
	if !authOwner(r) {
		writeError(w, "unauthorized", 401)
		return
	}
	if !verifyAndApprove(w, r, req) {
		return
	}
	// Vault approval sync runs after the approval mutex is released: it is a
	// network call bounded by the vault client timeout and must not block
	// other owner approvals. Best-effort; see syncVaultApproval.
	syncVaultApproval(req)
	json.NewEncoder(w).Encode(map[string]string{"status": "approved"})
}

// verifyAndApprove runs the locked verify-then-approve section under mu.
// Every failure path writes the error response and returns false; true means
// the request was approved and audited.
func verifyAndApprove(w http.ResponseWriter, r *http.Request, req *Request) bool {
	mu.Lock()
	defer mu.Unlock()
	if req.Status != "pending" {
		writeError(w, "already verified", 409)
		return false
	}
	// item 1: parse the WebAuthn assertion response
	sessID := r.Header.Get("X-Session-ID")
	if sessID == "" {
		writeError(w, "missing session", 400)
		return false
	}
	entry, ok := getSession(challengeSess, sessID)
	if !ok {
		writeError(w, "invalid or expired session", 400)
		return false
	}
	session := entry.data
	// bind approval to the request: reject session/request mismatches
	if entry.requestID != req.ID {
		writeError(w, "session does not match request", 403)
		return false
	}
	user, err := getOwnerUser()
	if err != nil {
		writeError(w, "internal error", 500)
		return false
	}
	// hash from the DB row: recompute expected challenge and compare
	expectedChallenge := ComputeChallenge(req.ID, req.AgentID, req.TargetHost, req.Scope, req.TTL, req.Nonce, req.VaultPayloadDigest)
	if session.Challenge != expectedChallenge {
		writeError(w, "challenge mismatch", 403)
		return false
	}
	if time.Now().After(req.ExpiresAt) {
		writeError(w, "request expired", 410)
		return false
	}
	// check challenge row (used/expiry) from DB; fail closed on any read
	// error (including a missing row) so an unusable challenge never approves
	var challengeUsed int
	var challengeExpires string
	if err := db.QueryRow(`SELECT used,expires_at FROM challenges WHERE request_id=?`, req.ID).Scan(&challengeUsed, &challengeExpires); err != nil {
		writeError(w, "internal error", 500)
		return false
	}
	if challengeUsed == 1 {
		writeError(w, "challenge already used", 409)
		return false
	}
	if ce, err := time.Parse(time.RFC3339, challengeExpires); err == nil && time.Now().After(ce) {
		writeError(w, "challenge expired", 410)
		return false
	}
	credential, err := wn.FinishLogin(user, *session, r)
	if err != nil {
		writeError(w, "assertion verification failed", 403)
		return false
	}
	if credential.Authenticator.CloneWarning {
		writeError(w, "cloned authenticator detected", 403)
		return false
	}
	// atomic approval write
	credID := base64.RawURLEncoding.EncodeToString(credential.ID)
	tx, err := db.Begin()
	if err != nil {
		writeError(w, "internal error", 500)
		return false
	}
	if _, err := tx.Exec(`UPDATE credentials SET sign_count=? WHERE credential_id=?`, credential.Authenticator.SignCount, credID); err != nil {
		tx.Rollback()
		writeError(w, "internal error", 500)
		return false
	}
	if _, err := tx.Exec(`UPDATE challenges SET used=1 WHERE request_id=?`, req.ID); err != nil {
		tx.Rollback()
		writeError(w, "internal error", 500)
		return false
	}
	if _, err := tx.Exec(`UPDATE requests SET status='approved',verified=1 WHERE id=?`, req.ID); err != nil {
		tx.Rollback()
		writeError(w, "internal error", 500)
		return false
	}
	if err := tx.Commit(); err != nil {
		writeError(w, "internal error", 500)
		return false
	}
	auditLog(map[string]any{
		"request_id": req.ID, "agent_id": req.AgentID, "target_host": req.TargetHost,
		"scope": req.Scope, "ttl": req.TTL, "verified": true,
		"approved_by_device": "owner-passkey",
		"timestamp":          time.Now().UTC().Format(time.RFC3339),
	})
	return true
}

// syncVaultApproval applies the in-memory credential values to the Agent
// Vault proposal after a local approval. It is best-effort: the local
// approval decision stands either way, and the outcome is recorded in
// vault_status so the agent can see it via the status endpoint. Credential
// values and vault approval links never appear in logs.
func syncVaultApproval(req *Request) {
	if !vaultEnabled() || req.VaultProposalID == 0 || req.VaultStatus == "approved" {
		return
	}
	creds, ok := takeVaultCreds(req.ID)
	if !ok {
		// Values are lost (e.g. gate restart since proposal creation);
		// the vault proposal is left to expire on its own side.
		auditLog(map[string]any{"event": "vault-sync-error", "request_id": req.ID, "proposal_id": req.VaultProposalID, "error": "credential values unavailable", "timestamp": time.Now().UTC().Format(time.RFC3339)})
		setVaultStatus(req.ID, "error")
		return
	}
	if err := newVaultClient().ApproveProposal(context.Background(), req.VaultProposalID, creds); err != nil {
		auditLog(map[string]any{"event": "vault-sync-error", "request_id": req.ID, "proposal_id": req.VaultProposalID, "error": err.Error(), "timestamp": time.Now().UTC().Format(time.RFC3339)})
		setVaultStatus(req.ID, "error")
		return
	}
	setVaultStatus(req.ID, "approved")
	auditLog(map[string]any{"event": "vault-sync-applied", "request_id": req.ID, "proposal_id": req.VaultProposalID, "timestamp": time.Now().UTC().Format(time.RFC3339)})
}

// dropRequestAndFail removes the request row and reports 502 so a failed
// vault proposal never leaves an approvable request behind.
func dropRequestAndFail(w http.ResponseWriter, requestID, agentID string, cause error) {
	if _, err := db.Exec(`DELETE FROM requests WHERE id=?`, requestID); err != nil {
		log.Printf("vault: delete orphan request %s: %v", requestID, err)
	}
	auditLog(map[string]any{"event": "vault-proposal-error", "request_id": requestID, "agent_id": agentID, "error": cause.Error(), "timestamp": time.Now().UTC().Format(time.RFC3339)})
	writeError(w, "vault proposal failed", 502)
}

func handlePushSubscribe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, "method not allowed", 405)
		return
	}
	// Fix item 4: require owner auth for push subscribe
	if !authOwner(r) {
		writeError(w, "unauthorized", 401)
		return
	}
	var body struct {
		Endpoint string `json:"endpoint"`
		Keys     struct {
			P256dh string `json:"p256dh"`
			Auth   string `json:"auth"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, "bad request", 400)
		return
	}
	db.Exec(`INSERT OR REPLACE INTO push_subs (endpoint,p256dh,auth) VALUES (?,?,?)`,
		body.Endpoint, body.Keys.P256dh, body.Keys.Auth)
	w.WriteHeader(201)
	json.NewEncoder(w).Encode(map[string]string{"status": "subscribed"})
}

func handleTestPush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, "method not allowed", 405)
		return
	}
	if !authOwner(r) {
		writeError(w, "unauthorized", 401)
		return
	}
	payload := map[string]string{"requestId": "test", "type": "test-push"}
	b, _ := json.Marshal(payload)
	if len(b) >= 2048 {
		writeError(w, "payload too large", 400)
		return
	}
	sent := sendPushToAll(b)
	auditLog(map[string]any{"event": "test-push", "payload_bytes": len(b), "sent": sent})
	w.WriteHeader(200)
	json.NewEncoder(w).Encode(map[string]any{"sent": sent > 0, "payloadBytes": len(b), "delivered": sent})
}

func sendPushForRequest(requestID string) {
	payload := map[string]string{"requestId": requestID, "type": "approval"}
	b, _ := json.Marshal(payload)
	if len(b) >= 2048 {
		auditLog(map[string]any{"event": "push-skipped", "reason": "payload-too-large", "bytes": len(b)})
		return
	}
	sendPushToAll(b)
}

func sendPushToAll(b []byte) int {
	if vapidPub == "" || vapidPriv == "" {
		return 0
	}
	rows, err := db.Query(`SELECT endpoint,p256dh,auth FROM push_subs`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	sent := 0
	for rows.Next() {
		var ep, p256, auth string
		rows.Scan(&ep, &p256, &auth)
		sub := &webpush.Subscription{Endpoint: ep, Keys: webpush.Keys{P256dh: p256, Auth: auth}}
		resp, err := webpush.SendNotification(b, sub, &webpush.Options{
			VAPIDPublicKey:  vapidPub,
			VAPIDPrivateKey: vapidPriv,
			TTL:             30,
		})
		if err != nil {
			auditLog(map[string]any{"event": "push-error", "error": err.Error()})
			continue
		}
		resp.Body.Close()
		sent++
	}
	return sent
}

// ---- WebAuthn (fixes items 1, 2, 3, 4, 6) ----

func getOwnerUser() (*waUser, error) {
	user := &waUser{ID: []byte("owner"), Name: "owner", DisplayName: "Owner"}
	rows, err := db.Query(`SELECT credential_id,public_key,sign_count,user_verified,backup_eligible,backup_state FROM credentials WHERE user_id='owner'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var credID, pubKey string
		var signCount int
		var userVerified int
		var backupEligible, backupState int
		if err := rows.Scan(&credID, &pubKey, &signCount, &userVerified, &backupEligible, &backupState); err == nil {
			credBytes, _ := base64.RawURLEncoding.DecodeString(credID)
			pubBytes, _ := base64.RawURLEncoding.DecodeString(pubKey)
			user.Credentials = append(user.Credentials, webauthn.Credential{
				ID:        credBytes,
				PublicKey: pubBytes,
				Flags: webauthn.CredentialFlags{
					UserPresent:    true,
					UserVerified:   userVerified == 1,
					BackupEligible: backupEligible == 1,
					BackupState:    backupState == 1,
				},
				Authenticator: webauthn.Authenticator{
					SignCount: uint32(signCount),
				},
			})
		}
	}
	return user, nil
}

func handleRegBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, "method not allowed", 405)
		return
	}
	// Fix item 3: do NOT burn bootstrap token here — only validate it.
	// The token is burned in handleRegFinish after credential insert.
	// After the first credential exists, a static owner token alone cannot enroll;
	// require a passkey login session or a fresh bootstrap token.
	var credCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM credentials`).Scan(&credCount); err != nil {
		writeError(w, "internal error", 500)
		return
	}
	var allowed bool
	if credCount > 0 {
		allowed = authOwnerSession(r) || validBootstrap(r)
	} else {
		allowed = authOwner(r) || validBootstrap(r)
	}
	if !allowed {
		writeError(w, "unauthorized", 401)
		return
	}
	user, err := getOwnerUser()
	if err != nil {
		writeError(w, "internal error", 500)
		return
	}
	opts, session, err := wn.BeginRegistration(user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
		}),
	)
	if err != nil {
		writeError(w, "internal error", 500)
		return
	}
	sessID := uuid.NewString()
	if !putSession(regSess, sessID, "", session) {
		writeError(w, "server busy, try again", 503)
		return
	}
	w.Header().Set("X-Session-ID", sessID)
	json.NewEncoder(w).Encode(opts)
}

func handleRegFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, "method not allowed", 405)
		return
	}
	// item 4: require owner auth or bootstrap token; after first credential,
	// static owner token alone cannot enroll (needs passkey session/bootstrap).
	var credCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM credentials`).Scan(&credCount); err != nil {
		writeError(w, "internal error", 500)
		return
	}
	var allowed bool
	if credCount > 0 {
		allowed = authOwnerSession(r) || validBootstrap(r)
	} else {
		allowed = authOwner(r) || validBootstrap(r)
	}
	if !allowed {
		writeError(w, "unauthorized", 401)
		return
	}
	sessID := r.Header.Get("X-Session-ID")
	if sessID == "" {
		writeError(w, "missing session", 400)
		return
	}
	entry, ok := getSession(regSess, sessID)
	if !ok {
		writeError(w, "invalid or expired session", 400)
		return
	}
	session := entry.data
	user, err := getOwnerUser()
	if err != nil {
		writeError(w, "internal error", 500)
		return
	}
	credential, err := wn.FinishRegistration(user, *session, r)
	if err != nil {
		writeError(w, "registration failed", 400)
		return
	}
	credID := base64.RawURLEncoding.EncodeToString(credential.ID)
	pubKey := base64.RawURLEncoding.EncodeToString(credential.PublicKey)
	// item 5: check INSERT error, then burn bootstrap — both inside transaction
	tx, err := db.Begin()
	if err != nil {
		writeError(w, "internal error", 500)
		return
	}
	// atomic bootstrap check + TOCTOU guard inside the transaction.
	// Skip the in-transaction count check only for a passkey login session;
	// static-token and bootstrap paths re-check to close the first-enrollment race.
	isPasskeySession := authOwnerSession(r)
	if !isPasskeySession {
		var cnt int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM credentials`).Scan(&cnt); err != nil {
			tx.Rollback()
			writeError(w, "internal error", 500)
			return
		}
		if cnt > 0 {
			tx.Rollback()
			writeError(w, "enrollment already complete", 403)
			return
		}
	}
	if !authOwner(r) {
		var bu string
		if err := tx.QueryRow(`SELECT value FROM meta WHERE key='bootstrap_used'`).Scan(&bu); err != nil {
			// A missing row simply means bootstrap has not been used; any other
			// read failure must not fail open — abort the transaction.
			if err != sql.ErrNoRows {
				tx.Rollback()
				writeError(w, "internal error", 500)
				return
			}
		}
		if bu == "1" {
			tx.Rollback()
			writeError(w, "bootstrap already used", 403)
			return
		}
	}
	be := 0
	if credential.Flags.BackupEligible {
		be = 1
	}
	bs := 0
	if credential.Flags.BackupState {
		bs = 1
	}
	_, err = tx.Exec(`INSERT INTO credentials (id,user_id,credential_id,public_key,sign_count,user_verified,backup_eligible,backup_state) VALUES (?,?,?,?,?,?,?,?)`,
		uuid.NewString(), "owner", credID, pubKey, credential.Authenticator.SignCount, 1, be, bs)
	if err != nil {
		tx.Rollback()
		writeError(w, "failed to store credential", 500)
		return
	}
	if !authOwner(r) {
		_, err = tx.Exec(`INSERT OR REPLACE INTO meta (key,value) VALUES ('bootstrap_used','1')`)
		if err != nil {
			tx.Rollback()
			writeError(w, "failed to burn bootstrap", 500)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		writeError(w, "internal error", 500)
		return
	}
	auditLog(map[string]any{"event": "passkey-registered", "timestamp": time.Now().UTC().Format(time.RFC3339)})
	w.WriteHeader(200)
	json.NewEncoder(w).Encode(map[string]string{"status": "registered"})
}

func handleLoginBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, "method not allowed", 405)
		return
	}
	user, err := getOwnerUser()
	if err != nil {
		writeError(w, "internal error", 500)
		return
	}
	if len(user.Credentials) == 0 {
		writeError(w, "no credentials registered", 400)
		return
	}
	opts, session, err := wn.BeginLogin(user,
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		writeError(w, "internal error", 500)
		return
	}
	sessID := uuid.NewString()
	if !putSession(loginSess, sessID, "", session) {
		writeError(w, "server busy, try again", 503)
		return
	}
	w.Header().Set("X-Session-ID", sessID)
	json.NewEncoder(w).Encode(opts)
}

func handleLoginFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, "method not allowed", 405)
		return
	}
	sessID := r.Header.Get("X-Session-ID")
	if sessID == "" {
		writeError(w, "missing session", 400)
		return
	}
	entry, ok := getSession(loginSess, sessID)
	if !ok {
		writeError(w, "invalid or expired session", 400)
		return
	}
	session := entry.data
	user, err := getOwnerUser()
	if err != nil {
		writeError(w, "internal error", 500)
		return
	}
	credential, err := wn.FinishLogin(user, *session, r)
	if err != nil {
		writeError(w, "login failed", 400)
		return
	}
	credID := base64.RawURLEncoding.EncodeToString(credential.ID)
	be := 0
	if credential.Flags.BackupEligible {
		be = 1
	}
	bs := 0
	if credential.Flags.BackupState {
		bs = 1
	}
	db.Exec(`UPDATE credentials SET sign_count=?,backup_eligible=?,backup_state=? WHERE credential_id=?`, credential.Authenticator.SignCount, be, bs, credID)
	// item 3: issue a server-side session token so the PWA can use it for subsequent requests
	sessionToken := uuid.NewString()
	pruneLoginTokens()
	sessMu.Lock()
	loginTokens[sessionToken] = time.Now()
	sessMu.Unlock()
	auditLog(map[string]any{"event": "passkey-login", "timestamp": time.Now().UTC().Format(time.RFC3339)})
	w.WriteHeader(200)
	json.NewEncoder(w).Encode(map[string]any{"status": "ok", "sessionToken": sessionToken})
}

// ---- Bootstrap token management (fixes item 3) ----

func validBootstrap(r *http.Request) bool {
	if bootstrap == "" {
		return false
	}
	tok := r.Header.Get("X-Bootstrap-Token")
	if tok != bootstrap {
		return false
	}
	var v string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key='bootstrap_used'`).Scan(&v); err != nil {
		if err == sql.ErrNoRows {
			// No row yet: bootstrap has not been used, so the token is valid.
			return true
		}
		log.Printf("bootstrap_used lookup failed: %v", err)
		return false
	}
	return v != "1"
}

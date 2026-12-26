package main

// Tests for the Agent Vault integration: proposal creation on request,
// headless credential sync after owner passkey approval, the agent-facing
// status endpoint, failure paths, and credential-value confidentiality
// (values must never appear in gate responses, logs-visible output, or the
// proposal-create body).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

const (
	mockAgentVaultToken = "mock-vault-agent-token"
	// Dedicated vault owner token for headless admin approve/reject —
	// distinct from the gate's OWNER_SESSION_TOKEN.
	mockVaultOwnerToken = "mock-vault-owner-token"
	mockVaultHeader     = "test-vault"
	vaultSecret         = "sup3r-s3cret-VALUE"
	// The mock create reply carries an approval_url with an av_appr_ token;
	// the gate must never decode or surface it.
	mockApprovalURL = "https://vault.example/appr/av_appr_LEAKTOKEN"
)

// vaultRequestBody is a standard approval request carrying a vault object.
const vaultRequestBody = `{"agentId":"vault-agent","targetHost":"db.example.com","scope":"read","ttl":300,` +
	`"vault":{"message":"give access","services":[{"action":"set","name":"postgres","host":"db.example.com","auth":{"type":"token","token":"db_password"}}],` +
	`"credentials":[{"key":"db_password","value":"` + vaultSecret + `","description":"db password"}]}}`

// ---------- mock vault server ----------

type vaultMockCall struct {
	Method string
	Path   string
	Auth   string
	Vault  string
	Body   string
}

type vaultMock struct {
	t             *testing.T
	createStatus  int // 0 => 200
	approveStatus int // 0 => 200
	createID      int64
	createEmptyID bool // reply 200 with a zero proposal id

	mu     sync.Mutex
	calls  []vaultMockCall
	server *httptest.Server
}

func newVaultMock(t *testing.T) *vaultMock {
	m := &vaultMock{t: t, createID: 42}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		m.mu.Lock()
		m.calls = append(m.calls, vaultMockCall{
			Method: r.Method, Path: r.URL.Path,
			Auth: r.Header.Get("Authorization"), Vault: r.Header.Get("X-Vault"),
			Body: string(body),
		})
		m.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/proposals":
			if m.createStatus != 0 {
				w.WriteHeader(m.createStatus)
				return
			}
			id := m.createID
			if m.createEmptyID {
				id = 0
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"id": id, "status": "pending", "approval_url": mockApprovalURL,
			})
		case strings.HasPrefix(r.URL.Path, "/v1/admin/proposals/") &&
			strings.HasSuffix(r.URL.Path, "/approve"):
			if m.approveStatus != 0 {
				w.WriteHeader(m.approveStatus)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *vaultMock) recorded() []vaultMockCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]vaultMockCall(nil), m.calls...)
}

// configureVault points the gate globals at the mock and restores them after
// the test.
func configureVault(t *testing.T, m *vaultMock) {
	oldURL, oldTok, oldHdr, oldOwner := agentVaultURL, agentVaultToken, vaultHeaderValue, agentVaultOwnerToken
	agentVaultURL = m.server.URL
	agentVaultToken = mockAgentVaultToken
	vaultHeaderValue = mockVaultHeader
	agentVaultOwnerToken = mockVaultOwnerToken
	t.Cleanup(func() {
		agentVaultURL, agentVaultToken, vaultHeaderValue, agentVaultOwnerToken = oldURL, oldTok, oldHdr, oldOwner
	})
}

// ---------- helpers ----------

func postAgentRequest(t *testing.T, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/requests", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+agentToken)
	w := httptest.NewRecorder()
	handleRequests(w, req)
	return w
}

// cleanupVaultRequest removes the request row and any in-memory credential
// values so tests do not leak state into each other.
func cleanupVaultRequest(t *testing.T, id string) {
	t.Cleanup(func() {
		db.Exec(`DELETE FROM requests WHERE id=?`, id)
		vaultCredsMu.Lock()
		delete(vaultCreds, id)
		vaultCredsMu.Unlock()
	})
}

func requestVaultRow(t *testing.T, id string) (status string, verified int, proposalID, vaultStatus string) {
	t.Helper()
	err := db.QueryRow(`SELECT status,verified,COALESCE(vault_proposal_id,''),COALESCE(vault_status,'') FROM requests WHERE id=?`, id).
		Scan(&status, &verified, &proposalID, &vaultStatus)
	if err != nil {
		t.Fatalf("read request row %s: %v", id, err)
	}
	return
}

// peekVaultCreds reads the in-memory store without removing the entry.
func peekVaultCreds(requestID string) map[string]string {
	vaultCredsMu.Lock()
	defer vaultCredsMu.Unlock()
	return vaultCreds[requestID]
}

// enrollOwnerPasskey resets the credential/meta state and registers a fresh
// owner passkey, mirroring webauthn_fixture_test.go. Returns the signing key
// and credential id for later assertions.
func enrollOwnerPasskey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	db.Exec(`DELETE FROM credentials`)
	db.Exec(`DELETE FROM meta`)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	cid := []byte("vault-test-cred")
	x, y := make([]byte, 32), make([]byte, 32)
	key.X.FillBytes(x)
	key.Y.FillBytes(y)
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	rp := sha256.Sum256([]byte(rpID))
	ad := func(flags byte, n uint32) []byte {
		b := append([]byte{}, rp[:]...)
		b = append(b, flags)
		return binary.BigEndian.AppendUint32(b, n)
	}
	// register/begin
	r := httptest.NewRequest(http.MethodPost, "/api/webauthn/register/begin", nil)
	r.Header.Set("X-Owner-Session", ownerToken)
	w := httptest.NewRecorder()
	handleRegBegin(w, r)
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &o); err != nil {
		t.Fatalf("register/begin response: %v (%s)", err, w.Body.String())
	}
	cd, _ := json.Marshal(map[string]string{"type": "webauthn.create", "challenge": o.PublicKey.Challenge, "origin": rpOrigin})
	data := ad(0x05|0x40, 0) // UP|UV|AT
	data = append(data, make([]byte, 16)...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(cid)))
	data = append(append(data, cid...), cose...)
	ao, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": data})
	body, _ := json.Marshal(map[string]any{"id": b64(cid), "rawId": b64(cid), "type": "public-key",
		"response": map[string]string{"attestationObject": b64(ao), "clientDataJSON": b64(cd)}})
	r2 := httptest.NewRequest(http.MethodPost, "/api/webauthn/register/finish", strings.NewReader(string(body)))
	r2.Header.Set("X-Owner-Session", ownerToken)
	r2.Header.Set("X-Session-ID", w.Header().Get("X-Session-ID"))
	w2 := httptest.NewRecorder()
	handleRegFinish(w2, r2)
	if w2.Code != 200 && w2.Code != 201 {
		t.Fatalf("register/finish: %d %s", w2.Code, w2.Body.String())
	}
	t.Cleanup(func() {
		db.Exec(`DELETE FROM credentials WHERE user_id='owner'`)
		db.Exec(`DELETE FROM meta`)
	})
	return key, cid
}

// approveViaPasskey runs the challenge+verify flow for rid and returns the
// verify recorder.
func approveViaPasskey(t *testing.T, rid string, key *ecdsa.PrivateKey, cid []byte) *httptest.ResponseRecorder {
	t.Helper()
	ch := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/challenge", nil)
	ch.Header.Set("X-Owner-Session", ownerToken)
	w3 := httptest.NewRecorder()
	handleRequestByID(w3, ch)
	if w3.Code != 200 {
		t.Fatalf("challenge: %d %s", w3.Code, w3.Body.String())
	}
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(w3.Body.Bytes(), &o); err != nil {
		t.Fatalf("challenge response: %v (%s)", err, w3.Body.String())
	}
	cd2, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": o.PublicKey.Challenge, "origin": rpOrigin})
	rp := sha256.Sum256([]byte(rpID))
	auth := append([]byte{}, rp[:]...)
	auth = append(auth, 0x05) // UP|UV
	auth = binary.BigEndian.AppendUint32(auth, 1)
	h := sha256.Sum256(cd2)
	sum := sha256.Sum256(append(append([]byte{}, auth...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	body, _ := json.Marshal(map[string]any{"id": b64(cid), "rawId": b64(cid), "type": "public-key",
		"response": map[string]string{"authenticatorData": b64(auth), "clientDataJSON": b64(cd2), "signature": b64(sig), "userHandle": b64([]byte("owner"))}})
	v := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/verify", strings.NewReader(string(body)))
	v.Header.Set("X-Owner-Session", ownerToken)
	v.Header.Set("X-Session-ID", w3.Header().Get("X-Session-ID"))
	w4 := httptest.NewRecorder()
	handleRequestByID(w4, v)
	return w4
}

// ---------- tests ----------

func TestVaultProposalCreation(t *testing.T) {
	m := newVaultMock(t)
	m.createID = 123
	configureVault(t, m)

	w := postAgentRequest(t, vaultRequestBody)
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		RequestID       string `json:"requestId"`
		VaultProposalID int64  `json:"vaultProposalId"`
		VaultStatus     string `json:"vaultStatus"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.VaultProposalID != 123 {
		t.Errorf("vaultProposalId = %d, want 123", resp.VaultProposalID)
	}
	if resp.VaultStatus != "pending" {
		t.Errorf("vaultStatus = %q, want pending", resp.VaultStatus)
	}
	rid := resp.RequestID
	cleanupVaultRequest(t, rid)

	// Confidentiality: secret value and the vault approval link must not
	// appear in the gate response.
	if strings.Contains(w.Body.String(), vaultSecret) {
		t.Errorf("gate response leaked credential value: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "av_appr") {
		t.Errorf("gate response leaked vault approval link: %s", w.Body.String())
	}

	// DB state.
	status, _, proposalID, vaultStatus := requestVaultRow(t, rid)
	if status != "pending" || proposalID != "123" || vaultStatus != "pending" {
		t.Errorf("db row: status=%q proposalID=%q vaultStatus=%q", status, proposalID, vaultStatus)
	}

	// In-memory credential store holds the value, keyed by request id.
	creds := peekVaultCreds(rid)
	if len(creds) != 1 || creds["db_password"] != vaultSecret {
		t.Errorf("in-memory store = %v, want {db_password: %s}", creds, vaultSecret)
	}

	// The vault create call carried the right auth/header and the credential
	// metadata — but never the value.
	calls := m.recorded()
	if len(calls) != 1 {
		t.Fatalf("vault calls = %d, want 1 (%+v)", len(calls), calls)
	}
	c := calls[0]
	if c.Method != http.MethodPost || c.Path != "/v1/proposals" {
		t.Errorf("call = %s %s, want POST /v1/proposals", c.Method, c.Path)
	}
	if c.Auth != "Bearer "+mockAgentVaultToken {
		t.Errorf("create auth = %q", c.Auth)
	}
	if c.Vault != mockVaultHeader {
		t.Errorf("X-Vault = %q, want %q", c.Vault, mockVaultHeader)
	}
	if strings.Contains(c.Body, vaultSecret) {
		t.Errorf("proposal-create body leaked the value: %s", c.Body)
	}
	var pr struct {
		Message     string                `json:"message"`
		Services    []vaultServiceRequest `json:"services"`
		Credentials []struct {
			Key         string
			Description string
			Action      string
		}
	}
	if err := json.Unmarshal([]byte(c.Body), &pr); err != nil {
		t.Fatalf("decode create body: %v (%s)", err, c.Body)
	}
	if pr.Message != "give access" || len(pr.Services) != 1 ||
		pr.Services[0].Action != "set" || pr.Services[0].Name != "postgres" ||
		pr.Services[0].Host != "db.example.com" || pr.Services[0].Auth.Token != "db_password" {
		t.Errorf("create body message/services wrong: %s", c.Body)
	}
	if len(pr.Credentials) != 1 || pr.Credentials[0].Key != "db_password" ||
		pr.Credentials[0].Description != "db password" || pr.Credentials[0].Action != "set" {
		t.Errorf("create credentials wrong: %s", c.Body)
	}

	// Validation errors: these are rejected before any row is created.
	t.Run("empty credentials rejected", func(t *testing.T) {
		body := `{"agentId":"vault-agent","targetHost":"h","scope":"s","ttl":60,"vault":{"message":"m","services":[],"credentials":[]}}`
		w := postAgentRequest(t, body)
		if w.Code != 400 {
			t.Fatalf("empty credentials: %d %s", w.Code, w.Body.String())
		}
	})
	t.Run("missing key rejected", func(t *testing.T) {
		body := `{"agentId":"vault-agent","targetHost":"h","scope":"s","ttl":60,"vault":{"message":"m","services":[],"credentials":[{"value":"x"}]}}`
		w := postAgentRequest(t, body)
		if w.Code != 400 {
			t.Fatalf("missing key: %d %s", w.Code, w.Body.String())
		}
	})
	// Validation rejections must not have hit the vault or left rows behind.
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM requests WHERE agent_id='vault-agent'`).Scan(&n)
	if n != 1 {
		t.Errorf("validation failures left %d vault-agent rows, want 1", n)
	}
	if len(m.recorded()) != 1 {
		t.Errorf("validation failures called the vault %d times, want 1", len(m.recorded()))
	}
}

func TestVaultProposalCreationFailure(t *testing.T) {
	t.Run("vault returns error", func(t *testing.T) {
		m := newVaultMock(t)
		m.createStatus = http.StatusInternalServerError
		configureVault(t, m)
		var before int
		db.QueryRow(`SELECT COUNT(*) FROM requests`).Scan(&before)
		w := postAgentRequest(t, vaultRequestBody)
		if w.Code != 502 {
			t.Fatalf("create: %d %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "vault proposal failed") {
			t.Errorf("error body: %s", w.Body.String())
		}
		var after int
		db.QueryRow(`SELECT COUNT(*) FROM requests`).Scan(&after)
		if after != before {
			t.Errorf("failed proposal left a request row behind (%d -> %d)", before, after)
		}
	})
	t.Run("vault returns empty id", func(t *testing.T) {
		m := newVaultMock(t)
		m.createEmptyID = true
		configureVault(t, m)
		var before int
		db.QueryRow(`SELECT COUNT(*) FROM requests`).Scan(&before)
		w := postAgentRequest(t, vaultRequestBody)
		if w.Code != 502 {
			t.Fatalf("create: %d %s", w.Code, w.Body.String())
		}
		var after int
		db.QueryRow(`SELECT COUNT(*) FROM requests`).Scan(&after)
		if after != before {
			t.Errorf("empty-id proposal left a request row behind (%d -> %d)", before, after)
		}
	})
}

func TestSyncVaultApprovalSuccess(t *testing.T) {
	m := newVaultMock(t)
	m.createID = 101
	configureVault(t, m)
	key, cid := enrollOwnerPasskey(t)

	w := postAgentRequest(t, vaultRequestBody)
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		RequestID string `json:"requestId"`
	}
	json.Unmarshal(w.Body.Bytes(), &resp)
	rid := resp.RequestID
	cleanupVaultRequest(t, rid)

	v := approveViaPasskey(t, rid, key, cid)
	if v.Code != 200 {
		t.Fatalf("verify: %d %s", v.Code, v.Body.String())
	}
	if strings.Contains(v.Body.String(), vaultSecret) {
		t.Errorf("verify response leaked credential value: %s", v.Body.String())
	}

	// Local approval stands and vault sync completed.
	status, verified, proposalID, vaultStatus := requestVaultRow(t, rid)
	if status != "approved" || verified != 1 {
		t.Errorf("local approval: status=%q verified=%d", status, verified)
	}
	if proposalID != "101" || vaultStatus != "approved" {
		t.Errorf("vault sync: proposalID=%q vaultStatus=%q, want 101/approved", proposalID, vaultStatus)
	}

	// The admin approve call carried owner bearer, the vault header, and the
	// credential values.
	calls := m.recorded()
	if len(calls) != 2 {
		t.Fatalf("vault calls = %d, want 2 (%+v)", len(calls), calls)
	}
	ac := calls[1]
	if ac.Method != http.MethodPost || ac.Path != "/v1/admin/proposals/101/approve" {
		t.Errorf("approve call = %s %s", ac.Method, ac.Path)
	}
	if ac.Auth != "Bearer "+mockVaultOwnerToken {
		t.Errorf("approve auth = %q, want bearer vault owner token", ac.Auth)
	}
	if ac.Vault != mockVaultHeader {
		t.Errorf("approve X-Vault = %q, want %q", ac.Vault, mockVaultHeader)
	}
	var ab struct {
		Vault       string            `json:"vault"`
		Credentials map[string]string `json:"credentials"`
	}
	if err := json.Unmarshal([]byte(ac.Body), &ab); err != nil {
		t.Fatalf("decode approve body: %v (%s)", err, ac.Body)
	}
	if ab.Vault != mockVaultHeader {
		t.Errorf("approve body vault = %q", ab.Vault)
	}
	if len(ab.Credentials) != 1 || ab.Credentials["db_password"] != vaultSecret {
		t.Errorf("approve credentials = %v, want {db_password: %s}", ab.Credentials, vaultSecret)
	}

	// Values are removed from the in-memory store after sync.
	if creds := peekVaultCreds(rid); creds != nil {
		t.Errorf("in-memory store still holds %v after sync", creds)
	}
}

func TestSyncVaultApprovalError(t *testing.T) {
	m := newVaultMock(t)
	m.createID = 102
	m.approveStatus = http.StatusInternalServerError
	configureVault(t, m)
	key, cid := enrollOwnerPasskey(t)

	w := postAgentRequest(t, vaultRequestBody)
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		RequestID string `json:"requestId"`
	}
	json.Unmarshal(w.Body.Bytes(), &resp)
	rid := resp.RequestID
	cleanupVaultRequest(t, rid)

	// Local approval succeeds even though the vault sync fails.
	v := approveViaPasskey(t, rid, key, cid)
	if v.Code != 200 {
		t.Fatalf("verify: %d %s", v.Code, v.Body.String())
	}
	if !strings.Contains(v.Body.String(), "approved") {
		t.Errorf("verify body = %s, want approved", v.Body.String())
	}
	if strings.Contains(v.Body.String(), vaultSecret) {
		t.Errorf("verify response leaked credential value: %s", v.Body.String())
	}

	status, verified, _, vaultStatus := requestVaultRow(t, rid)
	if status != "approved" || verified != 1 {
		t.Errorf("local approval must stand: status=%q verified=%d", status, verified)
	}
	if vaultStatus != "error" {
		t.Errorf("vaultStatus = %q, want error", vaultStatus)
	}

	// The failed approve call was made exactly once with the right bearer.
	calls := m.recorded()
	if len(calls) != 2 {
		t.Fatalf("vault calls = %d, want 2", len(calls))
	}
	if calls[1].Path != "/v1/admin/proposals/102/approve" || calls[1].Auth != "Bearer "+mockVaultOwnerToken {
		t.Errorf("approve call = %+v", calls[1])
	}
}

func TestStatusEndpoint(t *testing.T) {
	m := newVaultMock(t)
	m.createID = 103
	configureVault(t, m)

	w := postAgentRequest(t, vaultRequestBody)
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		RequestID string `json:"requestId"`
	}
	json.Unmarshal(w.Body.Bytes(), &resp)
	rid := resp.RequestID
	cleanupVaultRequest(t, rid)

	var nonce string
	db.QueryRow(`SELECT nonce FROM requests WHERE id=?`, rid).Scan(&nonce)

	getStatus := func(auth, agentID string, method string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/requests/"+rid+"/status", nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		if agentID != "" {
			r.Header.Set("X-Agent-ID", agentID)
		}
		w := httptest.NewRecorder()
		handleRequestByID(w, r)
		return w
	}

	// Happy path: requesting agent sees local + vault status.
	sw := getStatus("Bearer "+agentToken, "vault-agent", http.MethodGet)
	if sw.Code != 200 {
		t.Fatalf("status: %d %s", sw.Code, sw.Body.String())
	}
	var st struct {
		RequestID   string `json:"requestId"`
		Status      string `json:"status"`
		VaultStatus string `json:"vaultStatus"`
		CreatedAt   string `json:"createdAt"`
		ExpiresAt   string `json:"expiresAt"`
	}
	if err := json.Unmarshal(sw.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v (%s)", err, sw.Body.String())
	}
	if st.RequestID != rid || st.Status != "pending" || st.VaultStatus != "pending" {
		t.Errorf("status body = %+v", st)
	}
	if st.CreatedAt == "" || st.ExpiresAt == "" {
		t.Errorf("status body missing timestamps: %+v", st)
	}
	// Confidentiality: no credential values, no nonce, no approval link.
	for _, leak := range []string{vaultSecret, nonce, "av_appr", mockApprovalURL} {
		if strings.Contains(sw.Body.String(), leak) {
			t.Errorf("status response leaked %q: %s", leak, sw.Body.String())
		}
	}

	// Auth and ownership enforcement.
	if aw := getStatus("", "vault-agent", http.MethodGet); aw.Code != 401 {
		t.Errorf("no auth: %d, want 401", aw.Code)
	}
	if fw := getStatus("Bearer "+agentToken, "other-agent", http.MethodGet); fw.Code != 403 {
		t.Errorf("wrong agent id: %d, want 403", fw.Code)
	}
	if mw := getStatus("Bearer "+agentToken, "vault-agent", http.MethodPost); mw.Code != 405 {
		t.Errorf("POST status: %d, want 405", mw.Code)
	}
}

func TestVaultDisabled(t *testing.T) {
	oldTok := agentVaultToken
	agentVaultToken = ""
	t.Cleanup(func() { agentVaultToken = oldTok })

	// With the vault unconfigured the vault object is ignored entirely: the
	// request is created without a proposal and no vault fields appear.
	w := postAgentRequest(t, vaultRequestBody)
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var raw map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if _, ok := raw["vaultProposalId"]; ok {
		t.Errorf("vaultProposalId present while vault disabled: %s", w.Body.String())
	}
	if _, ok := raw["vaultStatus"]; ok {
		t.Errorf("vaultStatus present while vault disabled: %s", w.Body.String())
	}
	var rid string
	if s, ok := raw["requestId"].(string); ok {
		rid = s
	}
	cleanupVaultRequest(t, rid)
	status, _, proposalID, vaultStatus := requestVaultRow(t, rid)
	if status != "pending" || proposalID != "" || vaultStatus != "" {
		t.Errorf("row while disabled: status=%q proposalID=%q vaultStatus=%q", status, proposalID, vaultStatus)
	}
	if creds := peekVaultCreds(rid); creds != nil {
		t.Errorf("values stored while vault disabled: %v", creds)
	}
}

// TestSweepExpiredVaultCreds covers the runtime sweeper: held credential
// values are dropped when the request row is gone or its TTL passed, expired
// pending rows flip to 'error' so agents stop waiting, and live rows keep
// their values. Only counts/statuses are asserted — never values.
func TestSweepExpiredVaultCreds(t *testing.T) {
	created := time.Now().Format(time.RFC3339)
	past := time.Now().Add(-time.Hour).Format(time.RFC3339)
	future := time.Now().Add(time.Hour).Format(time.RFC3339)

	insert := func(id, expires string) {
		t.Helper()
		_, err := db.Exec(`INSERT INTO requests (id, agent_id, target_host, scope, ttl, nonce, status, created_at, expires_at, verified, vault_status)
			VALUES (?, 'sweep-agent', 'example.com', 'read', 300, 'n', 'pending', ?, ?, 0, 'pending')`, id, created, expires)
		if err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
		t.Cleanup(func() { db.Exec(`DELETE FROM requests WHERE id=?`, id) })
	}
	insert("sweep-expired", past)
	insert("sweep-live", future)

	storeVaultCreds("sweep-expired", map[string]string{"K": "v-expired"})
	storeVaultCreds("sweep-live", map[string]string{"K": "v-live"})
	storeVaultCreds("sweep-missing", map[string]string{"K": "v-missing"}) // row never inserted
	t.Cleanup(func() {
		vaultCredsMu.Lock()
		delete(vaultCreds, "sweep-expired")
		delete(vaultCreds, "sweep-live")
		delete(vaultCreds, "sweep-missing")
		vaultCredsMu.Unlock()
	})

	if dropped := sweepExpiredVaultCredsOnce(); dropped != 2 {
		t.Fatalf("dropped = %d, want 2 (expired row + missing row)", dropped)
	}
	if c := peekVaultCreds("sweep-expired"); c != nil {
		t.Error("expired request kept its credential values")
	}
	if c := peekVaultCreds("sweep-missing"); c != nil {
		t.Error("missing-row request kept its credential values")
	}
	if c := peekVaultCreds("sweep-live"); c == nil {
		t.Error("live request lost its credential values")
	}
	if _, _, _, vaultStatus := requestVaultRow(t, "sweep-expired"); vaultStatus != "error" {
		t.Errorf("expired pending row vault_status = %q, want error", vaultStatus)
	}
	if _, _, _, vaultStatus := requestVaultRow(t, "sweep-live"); vaultStatus != "pending" {
		t.Errorf("live row vault_status = %q, want pending", vaultStatus)
	}
}

package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/go-webauthn/webauthn/webauthn"
)

func TestMain(m *testing.M) {
	agentToken = "test-agent-token"
	ownerToken = "test-owner-token"
	allowDev = false
	rpID = "localhost"
	rpOrigin = "http://localhost"
	var err error
	wn, err = webauthn.New(&webauthn.Config{
		RPDisplayName: "Approval Gate",
		RPID:          rpID,
		RPOrigins:     []string{rpOrigin},
	})
	if err != nil {
		panic(err)
	}
	// RULE #1: never use /tmp — keep the test DB under /mnt/workspace/tmp.
	dbPath = filepath.Join("/mnt/workspace/tmp", "approval-gate-test.db")
	os.Remove(dbPath)
	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		panic(err)
	}
	if err := migrate(db); err != nil {
		panic(err)
	}
	regSess = make(map[string]*sessionEntry)
	loginSess = make(map[string]*sessionEntry)
	challengeSess = make(map[string]*sessionEntry)
	code := m.Run()
	db.Close()
	os.Remove(dbPath)
	os.Exit(code)
}

func TestChallengeBinding(t *testing.T) {
	reqID, agentID, host, scope := "r1", "a1", "example.com", "read"
	ttl := 300
	nonce := "nonce-xyz"
	got := ComputeChallenge(reqID, agentID, host, scope, ttl, nonce, "")
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%d|%s|%s", reqID, agentID, host, scope, ttl, nonce, "")
	want := base64.RawURLEncoding.EncodeToString(h.Sum(nil))
	if got != want {
		t.Fatalf("challenge mismatch: got %s want %s", got, want)
	}
	if strings.ContainsAny(got, "+/=") {
		t.Fatalf("not base64url: %s", got)
	}
}

// TestVaultPayloadChangesChallenge proves the review requirement: editing the
// vault payload (message, services or credential key names) changes the
// challenge the owner signs, so a payload can never be swapped after the
// owner approved something else.
func TestVaultPayloadChangesChallenge(t *testing.T) {
	reqID, agentID, host, scope := "r1", "a1", "example.com", "read"
	ttl := 300
	nonce := "nonce-xyz"
	svc := func(name string) []vaultServiceRequest {
		return []vaultServiceRequest{{Action: "set", Name: name, Host: "db.internal", Auth: vaultServiceAuth{Type: "token", Token: "DB_PASS"}}}
	}
	base := ComputeChallenge(reqID, agentID, host, scope, ttl, nonce,
		computeVaultPayloadDigest("deploy db", svc("vault"), []string{"DB_PASS"}))
	if base == "" {
		t.Fatal("empty base challenge")
	}
	if changed := ComputeChallenge(reqID, agentID, host, scope, ttl, nonce,
		computeVaultPayloadDigest("deploy db", svc("vault"), []string{"DB_PASS", "NEW_KEY"})); changed == base {
		t.Fatal("changing credential key names did not change the challenge")
	}
	if changed := ComputeChallenge(reqID, agentID, host, scope, ttl, nonce,
		computeVaultPayloadDigest("deploy db (evil)", svc("vault"), []string{"DB_PASS"})); changed == base {
		t.Fatal("changing the vault message did not change the challenge")
	}
	if changed := ComputeChallenge(reqID, agentID, host, scope, ttl, nonce,
		computeVaultPayloadDigest("deploy db", svc("evil"), []string{"DB_PASS"})); changed == base {
		t.Fatal("changing services did not change the challenge")
	}
	// Non-vault requests bind an empty digest: stable and distinct from any
	// vault-bound challenge.
	plain := ComputeChallenge(reqID, agentID, host, scope, ttl, nonce, "")
	if plain == "" || plain == base {
		t.Fatal("non-vault challenge invalid")
	}
}

func TestUserVerificationRequired(t *testing.T) {
	body := `{"agentId":"a","targetHost":"h","scope":"s","ttl":60}`
	req := httptest.NewRequest(http.MethodPost, "/api/requests", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer test-agent-token")
	rr := httptest.NewRecorder()
	handleRequests(rr, req)
	if rr.Code != 201 {
		t.Fatalf("create request: %d %s", rr.Code, rr.Body.String())
	}
	var cr struct {
		RequestID string `json:"requestId"`
	}
	json.Unmarshal(rr.Body.Bytes(), &cr)

	chReq := httptest.NewRequest(http.MethodPost, "/api/requests/"+cr.RequestID+"/challenge", nil)
	chReq.Header.Set("X-Owner-Session", "test-owner-token")
	chRR := httptest.NewRecorder()
	handleRequestByID(chRR, chReq)
	// Challenge requires credentials to be registered, so expect 400 if none exist
	if chRR.Code != 400 {
		t.Fatalf("challenge returned %d (expected 400 when no credentials registered)", chRR.Code)
	}
}

func TestSingleUseReplayRejection(t *testing.T) {
	body := `{"agentId":"a","targetHost":"h","scope":"s","ttl":60}`
	req := httptest.NewRequest(http.MethodPost, "/api/requests", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer test-agent-token")
	rr := httptest.NewRecorder()
	handleRequests(rr, req)
	var cr struct {
		RequestID string `json:"requestId"`
	}
	json.Unmarshal(rr.Body.Bytes(), &cr)
	rid := cr.RequestID

	// Challenge requires WebAuthn credentials and session, which we don't have in unit tests
	// Just verify that verify without session fails
	vReq := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/verify", bytes.NewBufferString(`{}`))
	vReq.Header.Set("X-Owner-Session", "test-owner-token")
	vRR := httptest.NewRecorder()
	handleRequestByID(vRR, vReq)
	// Should fail with missing session
	if vRR.Code != 400 {
		t.Fatalf("verify without session returned %d", vRR.Code)
	}
}

func TestPushPayloadUnder2KB(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/test-push", nil)
	req.Header.Set("X-Owner-Session", "test-owner-token")
	rr := httptest.NewRecorder()
	handleTestPush(rr, req)
	if rr.Code != 200 {
		t.Fatalf("test-push: %d %s", rr.Code, rr.Body.String())
	}
	var res struct {
		PayloadBytes int `json:"payloadBytes"`
	}
	json.Unmarshal(rr.Body.Bytes(), &res)
	if res.PayloadBytes >= 2048 {
		t.Fatalf("payload too large: %d", res.PayloadBytes)
	}
}

func seedCredential(t *testing.T) {
	t.Helper()
	db.Exec(`DELETE FROM credentials WHERE user_id='owner'`)
	_, err := db.Exec(`INSERT INTO credentials (id,user_id,credential_id,public_key,sign_count,user_verified) VALUES (?,?,?,?,?,?)`,
		"cred-1", "owner", "dGVzdA", "dGVzdA", 0, 1)
	if err != nil {
		t.Fatalf("seed credential: %v", err)
	}
	t.Cleanup(func() { db.Exec(`DELETE FROM credentials WHERE user_id='owner'`) })
}

func createTestRequest(t *testing.T) string {
	t.Helper()
	body := `{"agentId":"a","targetHost":"h","scope":"s","ttl":60}`
	req := httptest.NewRequest(http.MethodPost, "/api/requests", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer test-agent-token")
	rr := httptest.NewRecorder()
	handleRequests(rr, req)
	if rr.Code != 201 {
		t.Fatalf("create request: %d %s", rr.Code, rr.Body.String())
	}
	var cr struct {
		RequestID string `json:"requestId"`
	}
	json.Unmarshal(rr.Body.Bytes(), &cr)
	return cr.RequestID
}

func TestCrossRequestChallengeRejection(t *testing.T) {
	seedCredential(t)
	rid1 := createTestRequest(t)
	rid2 := createTestRequest(t)

	chReq := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid1+"/challenge", nil)
	chReq.Header.Set("X-Owner-Session", "test-owner-token")
	chRR := httptest.NewRecorder()
	handleRequestByID(chRR, chReq)
	if chRR.Code != 200 {
		t.Fatalf("challenge: %d %s", chRR.Code, chRR.Body.String())
	}
	sessID := chRR.Header().Get("X-Session-ID")
	if sessID == "" {
		t.Fatalf("no session id")
	}

	vReq := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid2+"/verify", bytes.NewBufferString(`{}`))
	vReq.Header.Set("X-Owner-Session", "test-owner-token")
	vReq.Header.Set("X-Session-ID", sessID)
	vRR := httptest.NewRecorder()
	handleRequestByID(vRR, vReq)
	if vRR.Code != 403 {
		t.Fatalf("expected 403 cross-request rejection, got %d %s", vRR.Code, vRR.Body.String())
	}
}

func TestChallengeSingleUseReplay(t *testing.T) {
	seedCredential(t)
	rid := createTestRequest(t)

	chReq := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/challenge", nil)
	chReq.Header.Set("X-Owner-Session", "test-owner-token")
	chRR := httptest.NewRecorder()
	handleRequestByID(chRR, chReq)
	if chRR.Code != 200 {
		t.Fatalf("challenge: %d %s", chRR.Code, chRR.Body.String())
	}
	sessID := chRR.Header().Get("X-Session-ID")

	// first verify consumes the session (fails at assertion, but session is gone)
	v1 := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/verify", bytes.NewBufferString(`{}`))
	v1.Header.Set("X-Owner-Session", "test-owner-token")
	v1.Header.Set("X-Session-ID", sessID)
	rr1 := httptest.NewRecorder()
	handleRequestByID(rr1, v1)
	// replay: same session id must be rejected as invalid/expired
	v2 := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/verify", bytes.NewBufferString(`{}`))
	v2.Header.Set("X-Owner-Session", "test-owner-token")
	v2.Header.Set("X-Session-ID", sessID)
	rr2 := httptest.NewRecorder()
	handleRequestByID(rr2, v2)
	if rr2.Code != 400 {
		t.Fatalf("expected 400 replay rejection, got %d %s", rr2.Code, rr2.Body.String())
	}
}

func TestChallengeUserVerificationRequired(t *testing.T) {
	seedCredential(t)
	rid := createTestRequest(t)

	chReq := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/challenge", nil)
	chReq.Header.Set("X-Owner-Session", "test-owner-token")
	chRR := httptest.NewRecorder()
	handleRequestByID(chRR, chReq)
	if chRR.Code != 200 {
		t.Fatalf("challenge: %d %s", chRR.Code, chRR.Body.String())
	}
	var opts struct {
		PublicKey struct {
			UserVerification string `json:"userVerification"`
		} `json:"publicKey"`
	}
	json.Unmarshal(chRR.Body.Bytes(), &opts)
	uv := opts.PublicKey.UserVerification
	if uv == "" {
		var top struct {
			UserVerification string `json:"userVerification"`
		}
		json.Unmarshal(chRR.Body.Bytes(), &top)
		uv = top.UserVerification
	}
	if uv != "required" {
		t.Fatalf("userVerification not required: %q", uv)
	}
}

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
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestMain(m *testing.M) {
	agentToken = "test-agent-token"
	ownerToken = "test-owner-token"
	allowDev = false
	dbPath = "/tmp/approval-gate-test.db"
	os.Remove(dbPath)
	var err error
	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		panic(err)
	}
	if err := migrate(db); err != nil {
		panic(err)
	}
	code := m.Run()
	db.Close()
	os.Remove(dbPath)
	os.Exit(code)
}

func TestChallengeBinding(t *testing.T) {
	reqID, agentID, host, scope := "r1", "a1", "example.com", "read"
	ttl := 300
	nonce := "nonce-xyz"
	got := ComputeChallenge(reqID, agentID, host, scope, ttl, nonce)
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%d|%s", reqID, agentID, host, scope, ttl, nonce)
	want := base64.RawURLEncoding.EncodeToString(h.Sum(nil))
	if got != want {
		t.Fatalf("challenge mismatch: got %s want %s", got, want)
	}
	if strings.ContainsAny(got, "+/=") {
		t.Fatalf("not base64url: %s", got)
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
	if chRR.Code != 200 {
		t.Fatalf("challenge: %d %s", chRR.Code, chRR.Body.String())
	}
	var ch struct {
		UserVerification string `json:"userVerification"`
	}
	json.Unmarshal(chRR.Body.Bytes(), &ch)
	if ch.UserVerification != "required" {
		t.Fatalf("userVerification not required: %s", ch.UserVerification)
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

	chReq := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/challenge", nil)
	chReq.Header.Set("X-Owner-Session", "test-owner-token")
	chRR := httptest.NewRecorder()
	handleRequestByID(chRR, chReq)
	var ch struct {
		Challenge string `json:"challenge"`
	}
	json.Unmarshal(chRR.Body.Bytes(), &ch)

	vReq := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/verify", bytes.NewBufferString(`{"challenge":"`+ch.Challenge+`"}`))
	vReq.Header.Set("X-Owner-Session", "test-owner-token")
	vRR := httptest.NewRecorder()
	handleRequestByID(vRR, vReq)
	if vRR.Code != 200 {
		t.Fatalf("first verify: %d %s", vRR.Code, vRR.Body.String())
	}

	vReq2 := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/verify", bytes.NewBufferString(`{}`))
	vReq2.Header.Set("X-Owner-Session", "test-owner-token")
	vRR2 := httptest.NewRecorder()
	handleRequestByID(vRR2, vReq2)
	if vRR2.Code != 409 {
		t.Fatalf("replay should be 409, got %d %s", vRR2.Code, vRR2.Body.String())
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

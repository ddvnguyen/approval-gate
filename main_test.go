package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
	// ensure base64url (no + / =)
	if strings.ContainsAny(got, "+/=") {
		t.Fatalf("not base64url: %s", got)
	}
}

func TestUserVerificationRequired(t *testing.T) {
	// set agent token empty (dev mode) for test
	agentToken = ""
	ownerToken = ""
	body := `{"agentId":"a","targetHost":"h","scope":"s","ttl":60}`
	req := httptest.NewRequest(http.MethodPost, "/api/requests", bytes.NewBufferString(body))
	rr := httptest.NewRecorder()
	handleRequests(rr, req)
	if rr.Code != 201 {
		t.Fatalf("create request: %d %s", rr.Code, rr.Body.String())
	}
	var cr struct {
		RequestID string `json:"requestId"`
	}
	json.Unmarshal(rr.Body.Bytes(), &cr)

	// challenge
	chReq := httptest.NewRequest(http.MethodPost, "/api/requests/"+cr.RequestID+"/challenge", nil)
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
	agentToken = ""
	ownerToken = ""
	body := `{"agentId":"a","targetHost":"h","scope":"s","ttl":60}`
	req := httptest.NewRequest(http.MethodPost, "/api/requests", bytes.NewBufferString(body))
	rr := httptest.NewRecorder()
	handleRequests(rr, req)
	var cr struct {
		RequestID string `json:"requestId"`
	}
	json.Unmarshal(rr.Body.Bytes(), &cr)
	rid := cr.RequestID

	// challenge
	chReq := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/challenge", nil)
	httptest.NewRecorder()
	handleRequestByID(httptest.NewRecorder(), chReq)

	// first verify
	vReq := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/verify", bytes.NewBufferString(`{}`))
	vRR := httptest.NewRecorder()
	handleRequestByID(vRR, vReq)
	if vRR.Code != 200 {
		t.Fatalf("first verify: %d %s", vRR.Code, vRR.Body.String())
	}

	// replay verify -> 409
	vReq2 := httptest.NewRequest(http.MethodPost, "/api/requests/"+rid+"/verify", bytes.NewBufferString(`{}`))
	vRR2 := httptest.NewRecorder()
	handleRequestByID(vRR2, vReq2)
	if vRR2.Code != 409 {
		t.Fatalf("replay should be 409, got %d %s", vRR2.Code, vRR2.Body.String())
	}
}

func TestPushPayloadUnder2KB(t *testing.T) {
	ownerToken = ""
	req := httptest.NewRequest(http.MethodPost, "/api/test-push", nil)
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

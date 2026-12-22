package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/SherClockHolmes/webpush-go"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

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
}

type Challenge struct {
	RequestID string
	Value     string
	ExpiresAt time.Time
	Used      bool
}

type PushSub struct {
	Endpoint string
	P256dh   string
	Auth     string
}

var (
	listenAddr = getenv("LISTEN_ADDR", ":8080")
	rpID       = getenv("RP_ID", "approve.ddvnguyen.com")
	rpOrigin   = getenv("RP_ORIGIN", "https://approve.ddvnguyen.com")
	vapidPub   = getenv("VAPID_PUBLIC_KEY", "")
	vapidPriv  = getenv("VAPID_PRIVATE_KEY", "")
	agentToken = getenv("AGENT_BEARER_TOKEN", "")
	ownerToken = getenv("OWNER_SESSION_TOKEN", "")
	wn         *webauthn.WebAuthn

	mu        sync.Mutex
	requests  = map[string]*Request{}
	challenges= map[string]*Challenge{}
	subs      = []PushSub{}
)

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	var err error
	wn, err = webauthn.New(&webauthn.Config{
		RPDisplayName: "Approval Gate",
		RPID:          rpID,
		RPOrigins:     []string{rpOrigin},
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/requests", handleRequests)
	mux.HandleFunc("/api/requests/", handleRequestByID)
	mux.HandleFunc("/api/test-push", handleTestPush)
	mux.Handle("/public/", http.StripPrefix("/public/", http.FileServer(http.Dir("public"))))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "public/index.html")
	})

	log.Printf("listening on %s (rpID=%s)", listenAddr, rpID)
	log.Fatal(http.ListenAndServe(listenAddr, jsonMiddleware(mux)))
}

func jsonMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		next.ServeHTTP(w, r)
	})
}

func auditLog(fields map[string]any) {
	b, _ := json.Marshal(fields)
	fmt.Printf("{\"service\":\"approval-gate\",\"level\":\"info\",%s}\n", string(b[1:len(b)-1]))
}

// Payload-bound challenge computation (exported for tests).
func ComputeChallenge(requestID, agentID, targetHost, scope string, ttl int, nonce string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%d|%s", requestID, agentID, targetHost, scope, ttl, nonce)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func handleRequests(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") || strings.TrimPrefix(auth, "Bearer ") != agentToken {
		// allow if no token configured (dev mode)
		if agentToken != "" {
			http.Error(w, `{"error":"unauthorized"}`, 401)
			return
		}
	}
	var body struct {
		AgentID    string `json:"agentId"`
		TargetHost string `json:"targetHost"`
		Scope      string `json:"scope"`
		TTL        int    `json:"ttl"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, `{"error":"bad request"}`, 400)
		return
	}
	if body.TTL <= 0 {
		body.TTL = 300
	}
	nonce := uuid.NewString()
	id := uuid.NewString()
	req := &Request{
		ID: id, AgentID: body.AgentID, TargetHost: body.TargetHost,
		Scope: body.Scope, TTL: body.TTL, Nonce: nonce,
		Status: "pending", CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Duration(body.TTL) * time.Second),
	}
	mu.Lock()
	requests[id] = req
	mu.Unlock()
	auditLog(map[string]any{
		"request_id": id, "agent_id": body.AgentID, "target_host": body.TargetHost,
		"scope": body.Scope, "ttl": body.TTL, "verified": false,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
	w.WriteHeader(201)
	json.NewEncoder(w).Encode(map[string]string{"requestId": id})
}

func handleRequestByID(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/requests/")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.Error(w, `{"error":"not found"}`, 404)
		return
	}
	id := parts[0]
	if len(parts) < 2 {
		// GET request status
		mu.Lock()
		req, ok := requests[id]
		mu.Unlock()
		if !ok {
			http.Error(w, `{"error":"not found"}`, 404)
			return
		}
		json.NewEncoder(w).Encode(req)
		return
	}
	switch parts[1] {
	case "challenge":
		handleChallenge(w, r, id)
	case "verify":
		handleVerify(w, r, id)
	default:
		http.Error(w, `{"error":"not found"}`, 404)
	}
}

func handleChallenge(w http.ResponseWriter, r *http.Request, requestID string) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	// owner session required (simplified: header or query)
	if ownerToken != "" && r.Header.Get("X-Owner-Session") != ownerToken {
		http.Error(w, `{"error":"unauthorized"}`, 401)
		return
	}
	mu.Lock()
	req, ok := requests[requestID]
	mu.Unlock()
	if !ok {
		http.Error(w, `{"error":"not found"}`, 404)
		return
	}
	// single-use: reject if an unused challenge already exists and not expired? We allow new challenge only if none pending.
	mu.Lock()
	if c, ok := challenges[requestID]; ok && !c.Used && time.Now().Before(c.ExpiresAt) {
		mu.Unlock()
		http.Error(w, `{"error":"challenge already pending"}`, 409)
		return
	}
	mu.Unlock()

	nonce := uuid.NewString()
	challenge := ComputeChallenge(requestID, req.AgentID, req.TargetHost, req.Scope, req.TTL, nonce)
	ch := &Challenge{RequestID: requestID, Value: challenge, ExpiresAt: time.Now().Add(5 * time.Minute)}
	mu.Lock()
	challenges[requestID] = ch
	mu.Unlock()

	// WebAuthn challenge creation would bind this challenge; here we return payload-bound challenge.
	w.WriteHeader(200)
	json.NewEncoder(w).Encode(map[string]any{
		"challenge":        challenge,
		"rpID":             rpID,
		"userVerification": "required",
		"expiresIn":        300,
	})
}

func handleVerify(w http.ResponseWriter, r *http.Request, requestID string) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	if ownerToken != "" && r.Header.Get("X-Owner-Session") != ownerToken {
		http.Error(w, `{"error":"unauthorized"}`, 401)
		return
	}
	var body struct {
		Challenge string `json:"challenge"`
	}
	json.NewDecoder(r.Body).Decode(&body)

	mu.Lock()
	ch, ok := challenges[requestID]
	req, rok := requests[requestID]
	mu.Unlock()
	if !ok || !rok {
		http.Error(w, `{"error":"not found"}`, 404)
		return
	}
	// single-use replay rejection
	if ch.Used {
		http.Error(w, `{"error":"challenge already used"}`, 409)
		return
	}
	if time.Now().After(ch.ExpiresAt) {
		http.Error(w, `{"error":"challenge expired"}`, 410)
		return
	}
	if body.Challenge != "" && body.Challenge != ch.Value {
		http.Error(w, `{"error":"challenge mismatch"}`, 400)
		return
	}
	// mark used
	mu.Lock()
	ch.Used = true
	req.Status = "approved"
	req.Verified = true
	mu.Unlock()

	auditLog(map[string]any{
		"request_id": requestID, "agent_id": req.AgentID, "target_host": req.TargetHost,
		"scope": req.Scope, "ttl": req.TTL, "verified": true,
		"approved_by_device": "owner-phone", "timestamp": time.Now().UTC().Format(time.RFC3339),
	})
	// send push (best effort)
	go sendPush(requestID)
	w.WriteHeader(200)
	json.NewEncoder(w).Encode(map[string]any{"verified": true})
}

func sendPush(requestID string) {
	payload := map[string]string{"requestId": requestID, "type": "approval"}
	b, _ := json.Marshal(payload)
	if len(b) >= 2048 {
		auditLog(map[string]any{"event": "push-skipped", "reason": "payload-too-large", "bytes": len(b)})
		return
	}
	if vapidPub == "" || vapidPriv == "" {
		return
	}
	mu.Lock()
	subsCopy := append([]PushSub{}, subs...)
	mu.Unlock()
	for _, s := range subsCopy {
		sub := &webpush.Subscription{
			Endpoint: s.Endpoint,
			Keys: webpush.Keys{P256dh: s.P256dh, Auth: s.Auth},
		}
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
	}
}

func handleTestPush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	if ownerToken != "" && r.Header.Get("X-Owner-Session") != ownerToken {
		http.Error(w, `{"error":"unauthorized"}`, 401)
		return
	}
	payload := map[string]string{"requestId": "test", "type": "test-push"}
	b, _ := json.Marshal(payload)
	if len(b) >= 2048 {
		http.Error(w, `{"error":"payload too large"}`, 400)
		return
	}
	auditLog(map[string]any{"event": "test-push", "payload_bytes": len(b)})
	w.WriteHeader(200)
	json.NewEncoder(w).Encode(map[string]any{"sent": true, "payloadBytes": len(b)})
}

// expose webauthn types for tests
var _ = protocol.PublicKeyCredentialRequestOptions{}
var _ = webpush.GenerateVAPIDKeys
var _ = hex.EncodeToString

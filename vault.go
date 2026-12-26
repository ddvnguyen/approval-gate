package main

// Agent Vault integration (optional).
//
// When AGENT_VAULT_TOKEN is set, the gate creates an Agent Vault proposal
// alongside approval requests that carry a vault object, and after the owner
// approves locally via passkey it applies the credential values headlessly
// through the vault admin API (bearer: AGENT_VAULT_OWNER_TOKEN, distinct from
// the gate's OWNER_SESSION_TOKEN). When the token is unset, all vault logic
// is skipped and the gate behaves exactly as before.
//
// Credential values never touch SQLite: they are held in memory keyed by
// request ID and sent to the vault only at approval time. A gate restart
// loses them, so migrate() sweeps requests stuck in vault_status='pending'
// to 'error' at startup — agents can then see via the status endpoint that
// the sync did not complete.
// A runtime sweeper (sweepExpiredVaultCreds, started by main) drops held
// values once their request expires or its row is gone, so stale values
// never linger in memory.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	agentVaultURL        = getenv("AGENT_VAULT_URL", "http://10.10.10.20:14321")
	agentVaultToken      = getenv("AGENT_VAULT_TOKEN", "")
	agentVaultOwnerToken = getenv("AGENT_VAULT_OWNER_TOKEN", "")
	vaultHeaderValue     = getenv("VAULT_HEADER_VALUE", "default")
)

// vaultEnabled reports whether Agent Vault integration is configured.
func vaultEnabled() bool { return agentVaultToken != "" }

// vaultCred is one credential entry in a proposal-create body. Per the
// vault contract only key/description/action travel here; values are stored
// separately (in memory) and sent at admin-approve time.
type vaultCred struct {
	Key         string `json:"key"`
	Description string `json:"description"`
	Action      string `json:"action"`
}

// vaultServiceAuth is the auth block of a service entry. The token is a
// credential key reference (the name of a key supplied at approve time),
// never a literal secret value.
type vaultServiceAuth struct {
	Type  string `json:"type"`
	Token string `json:"token"`
}

// vaultServiceRequest is one entry of the services array in a proposal
// create body. Per the vault contract services are objects, not strings:
// {action, name, host, auth{type, token}}, and the set action requires
// an auth block.
type vaultServiceRequest struct {
	Action string           `json:"action"`
	Name   string           `json:"name"`
	Host   string           `json:"host"`
	Auth   vaultServiceAuth `json:"auth"`
}

type vaultProposalRequest struct {
	Message     string                `json:"message"`
	Services    []vaultServiceRequest `json:"services"`
	Credentials []vaultCred           `json:"credentials"`
}

// vaultProposalResponse is the subset of the create-proposal reply the gate
// needs. approval_url is deliberately not decoded: it carries an av_appr_
// token that must never leak into gate responses or logs (the owner
// approves through the existing passkey flow instead).
type vaultProposalResponse struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
}

type vaultApproveRequest struct {
	Vault       string            `json:"vault"`
	Credentials map[string]string `json:"credentials"`
}

type vaultRejectRequest struct {
	Vault  string `json:"vault"`
	Reason string `json:"reason"`
}

type vaultClient struct {
	baseURL   string
	token     string
	headerVal string
	client    *http.Client
}

func newVaultClient() *vaultClient {
	return &vaultClient{
		baseURL:   strings.TrimRight(agentVaultURL, "/"),
		token:     agentVaultToken,
		headerVal: vaultHeaderValue,
		client:    &http.Client{Timeout: 10 * time.Second},
	}
}

func (c *vaultClient) do(ctx context.Context, method, path, bearer string, body, out any) error {
	var rdr *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("X-Vault", c.headerVal)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("vault %s %s: unexpected status %d", method, path, resp.StatusCode)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return err
		}
	}
	return nil
}

// adminPath builds an admin API path for a proposal ID. The ID is a JSON
// integer from the vault, so formatting it with %d can never escape the
// path segment; non-positive IDs are refused.
func adminPath(proposalID int64, action string) (string, error) {
	if proposalID <= 0 {
		return "", fmt.Errorf("vault: invalid proposal id")
	}
	return fmt.Sprintf("/v1/admin/proposals/%d/%s", proposalID, action), nil
}

// CreateProposal POSTs /v1/proposals with the agent vault token.
func (c *vaultClient) CreateProposal(ctx context.Context, pr vaultProposalRequest) (*vaultProposalResponse, error) {
	var out vaultProposalResponse
	if err := c.do(ctx, http.MethodPost, "/v1/proposals", c.token, pr, &out); err != nil {
		return nil, err
	}
	if out.ID <= 0 {
		return nil, fmt.Errorf("vault: create proposal returned non-positive id")
	}
	return &out, nil
}

// ApproveProposal applies credential values headlessly via the admin API.
// The bearer is the dedicated vault owner token (AGENT_VAULT_OWNER_TOKEN) —
// NOT the gate's OWNER_SESSION_TOKEN, which only authenticates the gate's
// own owner endpoints; vault is the configured X-Vault value.
func (c *vaultClient) ApproveProposal(ctx context.Context, proposalID int64, creds map[string]string) error {
	if agentVaultOwnerToken == "" {
		return fmt.Errorf("vault: AGENT_VAULT_OWNER_TOKEN is not set; cannot approve proposals")
	}
	path, err := adminPath(proposalID, "approve")
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path, agentVaultOwnerToken, vaultApproveRequest{Vault: c.headerVal, Credentials: creds}, nil)
}

// RejectProposal is implemented per the vault contract but not wired into
// the gate: approval requests have no reject/deny flow yet, so proposals
// for unapproved requests are left for the vault to expire on its own side.
func (c *vaultClient) RejectProposal(ctx context.Context, proposalID int64, reason string) error {
	if agentVaultOwnerToken == "" {
		return fmt.Errorf("vault: AGENT_VAULT_OWNER_TOKEN is not set; cannot reject proposals")
	}
	path, err := adminPath(proposalID, "reject")
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path, agentVaultOwnerToken, vaultRejectRequest{Vault: c.headerVal, Reason: reason}, nil)
}

// In-memory credential store, keyed by request ID. Values are deliberately
// not persisted: they are only needed between proposal creation and owner
// approval, and request TTLs are short (default 300s). See migrate() for
// the restart sweep.
var (
	vaultCredsMu sync.Mutex
	vaultCreds   = make(map[string]map[string]string)
)

func storeVaultCreds(requestID string, creds map[string]string) {
	vaultCredsMu.Lock()
	defer vaultCredsMu.Unlock()
	vaultCreds[requestID] = creds
}

// takeVaultCreds returns the stored credential values for a request and
// removes them from the store.
func takeVaultCreds(requestID string) (map[string]string, bool) {
	vaultCredsMu.Lock()
	defer vaultCredsMu.Unlock()
	creds, ok := vaultCreds[requestID]
	if ok {
		delete(vaultCreds, requestID)
	}
	return creds, ok
}

// setVaultStatus updates the vault_status column for a request. A failed
// write is logged, never fatal: the local approval decision already stands.
func setVaultStatus(requestID, status string) {
	if _, err := db.Exec(`UPDATE requests SET vault_status=? WHERE id=?`, status, requestID); err != nil {
		auditLog(map[string]any{"event": "vault-status-write-error", "request_id": requestID, "vault_status": status, "error": err.Error()})
	}
}

// sweepExpiredVaultCredsOnce drops held credential values whose request can
// no longer be approved: the row is gone or its TTL passed. A request that is
// merely approved keeps its values until the sync takes them — the two happen
// back to back. Rows expired while still vault_status='pending' flip to
// 'error' so agents stop waiting, mirroring the startup sweep in migrate().
// Only the dropped count is logged — never values or key names.
func sweepExpiredVaultCredsOnce() int {
	now := time.Now()
	vaultCredsMu.Lock()
	var doomed []string
	for id := range vaultCreds {
		var expiresStr string
		if err := db.QueryRow(`SELECT expires_at FROM requests WHERE id=?`, id).Scan(&expiresStr); err != nil {
			doomed = append(doomed, id) // row gone: values are unreachable
			continue
		}
		if exp, err := time.Parse(time.RFC3339, expiresStr); err != nil || now.After(exp) {
			doomed = append(doomed, id)
		}
	}
	for _, id := range doomed {
		delete(vaultCreds, id)
	}
	vaultCredsMu.Unlock()
	for _, id := range doomed {
		db.Exec(`UPDATE requests SET vault_status='error' WHERE id=? AND vault_status='pending'`, id)
	}
	if len(doomed) > 0 {
		auditLog(map[string]any{"event": "vault-creds-swept", "dropped": len(doomed), "timestamp": now.UTC().Format(time.RFC3339)})
	}
	return len(doomed)
}

// sweepExpiredVaultCreds runs the sweep on a one-minute ticker for the
// lifetime of the process; main starts it as a goroutine.
func sweepExpiredVaultCreds() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		sweepExpiredVaultCredsOnce()
	}
}

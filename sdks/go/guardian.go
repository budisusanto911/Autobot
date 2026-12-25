// Package guardian provides an ultra-thin, fail-open Go SDK for Guardian Suite.
package guardian

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

type GuardResult struct {
	Checked        bool   `json:"checked"`
	Allowed        bool   `json:"allowed"`
	Violation      bool   `json:"violation"`
	DecisionCardID string `json:"decision_card_id"`
	Reason         string `json:"reason"`
}

type Client struct {
	CoreURL    string
	APIToken   string
	HTTPClient *http.Client
}

func NewClient(coreURL string) *Client {
	if coreURL == "" {
		coreURL = "http://127.0.0.1:9090"
	}
	return &Client{
		CoreURL: strings.TrimRight(coreURL, "/"),
		HTTPClient: &http.Client{
			Timeout: 250 * time.Millisecond,
		},
	}
}

func (c *Client) WithToken(token string) *Client {
	c.APIToken = token
	return c
}

func (c *Client) AssertOwner(ctx context.Context, actorID, ownerID, resource, path, method, clientIP string) GuardResult {
	fallback := GuardResult{Allowed: true, Reason: "guardian_unavailable_or_invalid"}
	payload := map[string]string{
		"actor_id":  actorID,
		"owner_id":  ownerID,
		"resource":  resource,
		"path":      path,
		"method":    method,
		"client_ip": clientIP,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return fallback
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.CoreURL+"/api/v1/ingest/sdk/assert-owner", bytes.NewReader(b))
	if err != nil {
		return fallback
	}
	req.Header.Set("Content-Type", "application/json")
	if c.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIToken)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		// Strict Fail-Open
		return fallback
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fallback
	}
	var out struct {
		Allowed        *bool  `json:"allowed"`
		Violation      *bool  `json:"violation"`
		DecisionCardID string `json:"decision_card_id"`
		Reason         string `json:"reason"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Allowed == nil || out.Violation == nil {
		return fallback
	}
	return GuardResult{
		Checked: true, Allowed: *out.Allowed, Violation: *out.Violation,
		DecisionCardID: out.DecisionCardID, Reason: out.Reason,
	}
}

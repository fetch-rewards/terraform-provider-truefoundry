// Package client talks to the TrueFoundry control plane API.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	pageSize   = 100
	maxBody    = 4 << 20
	maxMessage = 300
	maxRetries = 3
)

// TokenSource returns a bearer token for the control plane.
type TokenSource func(ctx context.Context) (string, error)

// Client calls the control plane at a host with tokens from a TokenSource.
type Client struct {
	host      string
	http      *http.Client
	token     TokenSource
	userAgent string
	// backoff is the wait before a retry; tests shorten it.
	backoff func(attempt int) time.Duration
}

// New returns a client for the control plane at host.
func New(host string, httpClient *http.Client, tokens TokenSource, userAgent string) *Client {
	return &Client{
		host: strings.TrimRight(host, "/"),
		// The control plane API does not redirect. Following one would resend the bearer token,
		// possibly over plain HTTP, and would turn a PUT or DELETE into a GET that seems to succeed.
		http:      withoutRedirects(httpClient),
		token:     tokens,
		userAgent: userAgent,
		backoff:   func(attempt int) time.Duration { return time.Duration(1<<attempt) * time.Second },
	}
}

// VirtualAccount is a virtual account as the control plane returns it.
type VirtualAccount struct {
	ID       string                 `json:"id"`
	Manifest VirtualAccountManifest `json:"manifest"`
}

// VirtualAccountManifest is the declarative form of a virtual account.
type VirtualAccountManifest struct {
	Type                    string                    `json:"type"`
	Name                    string                    `json:"name"`
	IdentityProviderMapping []IdentityProviderMapping `json:"identity_provider_mapping,omitempty"`
	OwnedBy                 *OwnedBy                  `json:"ownedBy,omitempty"`
	Tags                    map[string]string         `json:"tags,omitempty"`
}

// IdentityProviderMapping lets tokens from an identity provider whose claims match act as the account.
type IdentityProviderMapping struct {
	IdentityProvider string            `json:"identity_provider"`
	Claims           map[string]string `json:"claims"`
}

// OwnedBy names the team that owns an account.
type OwnedBy struct {
	Team string `json:"team"`
}

// RoleBinding is a role binding as the control plane returns it.
type RoleBinding struct {
	ID       string              `json:"id"`
	Name     string              `json:"name"`
	Manifest RoleBindingManifest `json:"manifest"`
}

// RoleBindingManifest is the declarative form of a role binding.
type RoleBindingManifest struct {
	Type        string                  `json:"type"`
	Name        string                  `json:"name"`
	Subjects    []RoleBindingSubject    `json:"subjects"`
	Permissions []RoleBindingPermission `json:"permissions"`
}

// RoleBindingSubject is a principal a role binding grants to.
type RoleBindingSubject struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

// RoleBindingPermission is a role granted on a resource.
type RoleBindingPermission struct {
	ResourceType string `json:"resourceType"`
	ResourceFqn  string `json:"resourceFqn"`
	Role         string `json:"role"`
}

type pagination struct {
	Total int `json:"total"`
}

// FindVirtualAccount returns the virtual account named name, or nil when there is none. The name
// search also matches longer names, so the match is repeated exactly.
func (c *Client) FindVirtualAccount(ctx context.Context, name string) (*VirtualAccount, error) {
	for offset := 0; ; offset += pageSize {
		var page struct {
			Data []VirtualAccount `json:"data"`
		}
		if err := c.do(ctx, http.MethodGet, "/api/svc/v1/virtual-accounts", pageQuery(offset, url.Values{"nameSearchQuery": {name}}), nil, &page); err != nil {
			return nil, err
		}
		for i := range page.Data {
			if page.Data[i].Manifest.Name == name {
				return &page.Data[i], nil
			}
		}
		if len(page.Data) < pageSize {
			return nil, nil
		}
	}
}

// FindRoleBinding returns the role binding named name, or nil when there is none.
func (c *Client) FindRoleBinding(ctx context.Context, name string) (*RoleBinding, error) {
	for offset := 0; ; {
		var page struct {
			Data       []RoleBinding `json:"data"`
			Pagination pagination    `json:"pagination"`
		}
		if err := c.do(ctx, http.MethodGet, "/api/svc/v1/role-bindings", pageQuery(offset, url.Values{"name": {name}}), nil, &page); err != nil {
			return nil, err
		}
		for i := range page.Data {
			if page.Data[i].Name == name {
				return &page.Data[i], nil
			}
		}
		offset += len(page.Data)
		if len(page.Data) == 0 || offset >= page.Pagination.Total {
			return nil, nil
		}
	}
}

// ApplyVirtualAccount creates or replaces the virtual account the manifest names.
func (c *Client) ApplyVirtualAccount(ctx context.Context, manifest VirtualAccountManifest) error {
	manifest.Type = "virtual-account"
	return c.apply(ctx, manifest)
}

// ApplyRoleBinding creates or replaces the role binding the manifest names.
func (c *Client) ApplyRoleBinding(ctx context.Context, manifest RoleBindingManifest) error {
	manifest.Type = "role-binding"
	return c.apply(ctx, manifest)
}

func (c *Client) apply(ctx context.Context, manifest any) error {
	return c.do(ctx, http.MethodPut, "/api/svc/v1/apply", nil, map[string]any{"manifest": manifest, "dryRun": false}, nil)
}

// DeleteVirtualAccount deletes the virtual account with id.
func (c *Client) DeleteVirtualAccount(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/svc/v1/virtual-accounts/"+url.PathEscape(id), nil, nil, nil)
}

// DeleteRoleBinding deletes the role binding with id.
func (c *Client) DeleteRoleBinding(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/svc/v1/role-bindings/"+url.PathEscape(id), nil, nil, nil)
}

func pageQuery(offset int, q url.Values) url.Values {
	q.Set("limit", strconv.Itoa(pageSize))
	q.Set("offset", strconv.Itoa(offset))
	return q
}

// StatusError is a response outside 2xx. Its message never contains a token.
type StatusError struct {
	Method, Path string
	Status       int
	Message      string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("TrueFoundry %s %s returned %d: %s", e.Method, e.Path, e.Status, e.Message)
}

// IsNotFound reports whether err is a 404 from the control plane.
func IsNotFound(err error) bool {
	var status *StatusError
	return errors.As(err, &status) && status.Status == http.StatusNotFound
}

func retryable(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// do sends one request, retrying responses that ask to be retried. Every call is idempotent: reads,
// deletes by id, and declarative applies.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var encoded []byte
	if body != nil {
		var err error
		if encoded, err = json.Marshal(body); err != nil {
			return err
		}
	}
	target := c.host + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	for attempt := 0; ; attempt++ {
		err := c.send(ctx, method, path, target, encoded, out)
		var status *StatusError
		if attempt == maxRetries || !errors.As(err, &status) || !retryable(status.Status) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(c.backoff(attempt)):
		}
	}
}

func (c *Client) send(ctx context.Context, method, path, target string, body []byte, out any) error {
	token, err := c.token(ctx)
	if err != nil {
		return fmt.Errorf("authenticate to TrueFoundry: %w", err)
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("TrueFoundry %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("read TrueFoundry %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &StatusError{Method: method, Path: path, Status: resp.StatusCode, Message: redact(errorMessage(raw), token)}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode TrueFoundry %s %s: %w", method, path, err)
		}
	}
	return nil
}

// errorMessage returns the message of an error response, or its start when it has none.
func errorMessage(raw []byte) string {
	var parsed struct {
		Message string `json:"message"`
		Detail  string `json:"detail"`
	}
	if json.Unmarshal(raw, &parsed) == nil {
		if parsed.Message != "" {
			return parsed.Message
		}
		if parsed.Detail != "" {
			return parsed.Detail
		}
	}
	return string(raw)
}

// redact removes secret from s and shortens it at a rune boundary.
func redact(s string, secrets ...string) string {
	// Every secret is replaced before the message is cut, so none survives as a prefix.
	for _, secret := range secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "<redacted>")
		}
	}
	if len(s) <= maxMessage {
		return s
	}
	cut := maxMessage
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

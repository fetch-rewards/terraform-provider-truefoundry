package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// tokenExchangeGrant is the OAuth 2.0 token exchange grant type (RFC 8693).
const tokenExchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"

// tenantPattern keeps a tenant name to one path segment of its issuer URL.
var tenantPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// NormalizeHost returns the control plane URL in canonical form: HTTPS, a lowercase host without the
// default port, and no trailing slash. The control plane reports its own URLs in that form, so
// comparing them to the configured host would otherwise fail on spelling alone.
func NormalizeHost(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		// The value is not echoed: it may carry credentials or a query that should not be logged.
		return "", errors.New("must be an absolute https:// URL without credentials, query or fragment")
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // IPv6
	}
	if port := u.Port(); port != "" && port != "443" {
		host += ":" + port
	}
	return "https://" + host + strings.TrimRight(u.EscapedPath(), "/"), nil
}

// sameOrigin reports whether a and b have the same scheme, host and port, ignoring case and the
// default HTTPS port.
func sameOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		return "443"
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

// LookupTenant asks the control plane at host, which NormalizeHost returned, for the name of the
// tenant it serves there. The TrueFoundry CLI makes the same request when it logs in; it needs no
// credentials.
func LookupTenant(ctx context.Context, httpClient *http.Client, host string) (string, error) {
	u, err := url.Parse(host)
	if err != nil {
		return "", err
	}
	location := host + "/api/svc/v1/tenant-id?hostName=" + url.QueryEscape(u.Hostname())
	// The response also names a login server; that one signs users in, while workload tokens are
	// exchanged at the tenant's own issuer, so it is not read.
	var info struct {
		TenantName      string `json:"tenant_name"`
		TenantNameCamel string `json:"tenantName"`
	}
	if err := getJSON(ctx, httpClient, location, &info); err != nil {
		return "", fmt.Errorf("look up the tenant at %s: %w", host, err)
	}
	tenant := info.TenantName
	if tenant == "" {
		tenant = info.TenantNameCamel
	}
	switch {
	case tenant == "":
		return "", fmt.Errorf("the control plane at %s did not name its tenant", host)
	case !tenantPattern.MatchString(tenant):
		return "", fmt.Errorf("the control plane at %s named tenant %q, which is not a valid tenant name", host, tenant)
	}
	return tenant, nil
}

// issuerOf is the OAuth 2.0 issuer of tenant on the control plane at host. It serves the tenant's
// OpenID Connect discovery document.
func issuerOf(host, tenant string) string {
	return host + "/" + tenant
}

// DiscoverTokenEndpoint reads the token endpoint from the OpenID Connect discovery document of
// issuer. A web identity token is sent to that endpoint, so the document must name issuer as its
// own, the endpoint must use HTTPS on the issuer's host, and redirects are never followed.
func DiscoverTokenEndpoint(ctx context.Context, httpClient *http.Client, issuer string) (string, error) {
	issuerURL, err := url.Parse(issuer)
	if err != nil || issuerURL.Scheme != "https" || issuerURL.Host == "" {
		return "", fmt.Errorf("issuer %s is not an absolute https:// URL", issuer)
	}
	location := issuer + "/.well-known/openid-configuration"
	var doc struct {
		Issuer        string   `json:"issuer"`
		TokenEndpoint string   `json:"token_endpoint"`
		GrantTypes    []string `json:"grant_types_supported"`
	}
	if err := getJSON(ctx, httpClient, location, &doc); err != nil {
		return "", fmt.Errorf("read the discovery document of %s: %w", issuer, err)
	}
	// OpenID Connect Discovery 1.0, section 4.3: the document must name the issuer it was fetched
	// for. Spelling differences in the host are tolerated; a different host or tenant is not.
	named, err := url.Parse(doc.Issuer)
	switch {
	case err != nil || named.Scheme == "" || named.Host == "":
		return "", fmt.Errorf("the discovery document of %s names issuer %q, which is not a URL", issuer, doc.Issuer)
	case !sameOrigin(named, issuerURL) && strings.EqualFold(named.Scheme, "https"):
		return "", fmt.Errorf("the control plane names its issuer %s, on another host; set host to https://%s",
			doc.Issuer, named.Host)
	case !sameOrigin(named, issuerURL):
		return "", fmt.Errorf("the discovery document of %s names issuer %q, which is not on %s", issuer, doc.Issuer, issuerURL.Host)
	case strings.TrimRight(named.EscapedPath(), "/") != strings.TrimRight(issuerURL.EscapedPath(), "/"):
		return "", fmt.Errorf("the discovery document of %s names issuer %q", issuer, doc.Issuer)
	}
	endpoint, err := url.Parse(doc.TokenEndpoint)
	if err != nil || endpoint.Scheme != "https" || !sameOrigin(endpoint, issuerURL) {
		return "", fmt.Errorf("the discovery document of %s names token endpoint %q, want an https:// URL on %s",
			issuer, doc.TokenEndpoint, issuerURL.Host)
	}
	if len(doc.GrantTypes) > 0 && !slices.Contains(doc.GrantTypes, tokenExchangeGrant) {
		return "", fmt.Errorf("issuer %s does not support token exchange", issuer)
	}
	return doc.TokenEndpoint, nil
}

// getJSON decodes the JSON at location into out, retrying transient failures. Redirects are
// returned as errors, not followed.
func getJSON(ctx context.Context, httpClient *http.Client, location string, out any) error {
	return withRetries(ctx, func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := withoutRedirects(httpClient).Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return &httpError{status: resp.StatusCode, msg: fmt.Sprintf("GET %s returned HTTP %d", location, resp.StatusCode)}
		}
		// A web app can answer any path with its page, so a 200 is not yet a JSON document.
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(out); err != nil {
			return fmt.Errorf("GET %s did not return JSON: %w", location, err)
		}
		return nil
	})
}

// httpError is an unsuccessful response to a login request: the tenant lookup, discovery or the
// token exchange.
type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

// retryWait is the wait before retry number attempt of a login request; tests shorten it.
var retryWait = func(attempt int) time.Duration { return time.Duration(1<<attempt) * time.Second }

// withRetries runs call until it succeeds, fails with a response that is not worth retrying, or has
// been retried maxRetries times. It retries the statuses the API client retries.
func withRetries(ctx context.Context, call func() error) error {
	for attempt := 0; ; attempt++ {
		err := call()
		var failed *httpError
		if err == nil || attempt == maxRetries || !errors.As(err, &failed) || !retryable(failed.status) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(retryWait(attempt)):
		}
	}
}

// withoutRedirects returns a copy of httpClient that returns redirects instead of following them.
func withoutRedirects(httpClient *http.Client) *http.Client {
	c := *httpClient
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

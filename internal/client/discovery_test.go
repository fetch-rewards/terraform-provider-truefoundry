package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// controlPlane serves the tenant lookup, and tenant "tenant"'s discovery document, built from the
// server's own URL by doc, and token endpoint. It counts requests to each.
type controlPlane struct {
	server    *httptest.Server
	doc       func(base string) map[string]any
	tenant    any // the tenant lookup's response
	hostName  atomic.Value
	lookups   atomic.Int32
	reads     atomic.Int32
	exchanges atomic.Int32
	// unavailable is how many token exchanges to refuse with HTTP 503 first.
	unavailable atomic.Int32
}

func newControlPlane(t *testing.T) *controlPlane {
	t.Helper()
	c := &controlPlane{doc: validDocument, tenant: map[string]string{"tenant_name": "tenant", "auth_server_url": "https://login.example.com"}}
	c.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/svc/v1/tenant-id":
			c.lookups.Add(1)
			c.hostName.Store(r.URL.Query().Get("hostName"))
			_ = json.NewEncoder(w).Encode(c.tenant)
		case "/tenant/.well-known/openid-configuration":
			c.reads.Add(1)
			_ = json.NewEncoder(w).Encode(c.doc(c.server.URL))
		case "/tenant/oauth2/v1/token":
			c.exchanges.Add(1)
			if c.unavailable.Add(-1) >= 0 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"access","expires_in":600}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(c.server.Close)
	return c
}

func validDocument(base string) map[string]any {
	return map[string]any{
		"issuer":                base + "/tenant",
		"token_endpoint":        base + "/tenant/oauth2/v1/token",
		"grant_types_supported": []string{"authorization_code", tokenExchangeGrant},
	}
}

func TestNormalizeHost(t *testing.T) {
	for raw, want := range map[string]string{
		"https://truefoundry.example.com":           "https://truefoundry.example.com",
		"https://TrueFoundry.Example.COM/":          "https://truefoundry.example.com",
		"HTTPS://truefoundry.example.com:443":       "https://truefoundry.example.com",
		"https://truefoundry.example.com:8443/":     "https://truefoundry.example.com:8443",
		"https://truefoundry.example.com/control//": "https://truefoundry.example.com/control",
		" https://truefoundry.example.com ":         "https://truefoundry.example.com",
		"https://[::1]:8443":                        "https://[::1]:8443",
		"https://[::1]:443":                         "https://[::1]",
	} {
		if got, err := NormalizeHost(raw); err != nil || got != want {
			t.Errorf("NormalizeHost(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	if _, err := NormalizeHost("https://user:hunter2@truefoundry.example.com"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("got %v, want an error that does not echo the password", err)
	}
	for _, raw := range []string{
		"http://truefoundry.example.com",
		"truefoundry.example.com",
		"https://",
		"https://user:secret@truefoundry.example.com",
		"https://truefoundry.example.com?tenant=x",
		"https://truefoundry.example.com#x",
	} {
		if got, err := NormalizeHost(raw); err == nil {
			t.Errorf("NormalizeHost(%q) = %q; want an error", raw, got)
		}
	}
}

func TestSameOrigin(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://a.example.com/x", "https://A.Example.com/y", true},
		{"https://a.example.com", "https://a.example.com:443", true},
		{"HTTPS://a.example.com", "https://a.example.com", true},
		{"https://a.example.com", "https://a.example.com:8443", false},
		{"https://a.example.com", "http://a.example.com", false},
		{"https://a.example.com", "https://b.example.com", false},
	} {
		a, _ := url.Parse(tc.a)
		b, _ := url.Parse(tc.b)
		if got := sameOrigin(a, b); got != tc.want {
			t.Errorf("sameOrigin(%s, %s) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestLookupTenant(t *testing.T) {
	t.Run("asks for the host's tenant", func(t *testing.T) {
		c := newControlPlane(t)
		got, err := LookupTenant(context.Background(), c.server.Client(), c.server.URL)
		if err != nil || got != "tenant" {
			t.Fatalf("got %q, %v; want tenant", got, err)
		}
		u, _ := url.Parse(c.server.URL)
		if c.hostName.Load() != u.Hostname() {
			t.Errorf("sent hostName %v, want %s", c.hostName.Load(), u.Hostname())
		}
	})
	t.Run("reads the camel case field", func(t *testing.T) {
		c := newControlPlane(t)
		c.tenant = map[string]string{"tenantName": "tenant"}
		if got, err := LookupTenant(context.Background(), c.server.Client(), c.server.URL); err != nil || got != "tenant" {
			t.Fatalf("got %q, %v; want tenant", got, err)
		}
	})
	for name, tc := range map[string]struct {
		tenant any
		want   string
	}{
		"a missing name":          {map[string]string{}, "did not name its tenant"},
		"a name with a slash":     {map[string]string{"tenant_name": "../other"}, "not a valid tenant name"},
		"a name that is not text": {map[string]int{"tenant_name": 7}, "did not return JSON"},
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			c := newControlPlane(t)
			c.tenant = tc.tenant
			if got, err := LookupTenant(context.Background(), c.server.Client(), c.server.URL); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %q, %v; want an error containing %q", got, err, tc.want)
			}
		})
	}
	t.Run("refuses a web page", func(t *testing.T) {
		// A web app can answer every path with its page, so a wrong host can return 200.
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("<!doctype html><title>app</title>"))
		}))
		defer server.Close()
		_, err := LookupTenant(context.Background(), server.Client(), server.URL)
		if err == nil || !strings.Contains(err.Error(), "did not return JSON") {
			t.Errorf("got %v, want a JSON error", err)
		}
	})
	t.Run("never follows a redirect", func(t *testing.T) {
		elsewhere := newControlPlane(t)
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.server.URL+r.URL.RequestURI(), http.StatusFound)
		}))
		defer server.Close()
		_, err := LookupTenant(context.Background(), server.Client(), server.URL)
		if err == nil || !strings.Contains(err.Error(), "HTTP 302") || elsewhere.lookups.Load() != 0 {
			t.Errorf("got %v after %d lookups elsewhere; want an HTTP 302 error and none", err, elsewhere.lookups.Load())
		}
	})
}

func TestDiscoverTokenEndpoint(t *testing.T) {
	t.Run("returns the tenant's token endpoint", func(t *testing.T) {
		c := newControlPlane(t)
		got, err := DiscoverTokenEndpoint(context.Background(), c.server.Client(), issuerOf(c.server.URL, "tenant"))
		if err != nil || got != c.server.URL+"/tenant/oauth2/v1/token" {
			t.Fatalf("got %q, %v; want the tenant's token endpoint", got, err)
		}
	})
	t.Run("tolerates how the issuer is spelled", func(t *testing.T) {
		c := newControlPlane(t)
		c.doc = func(base string) map[string]any {
			doc := validDocument(base)
			doc["issuer"] = "HTTPS://" + strings.TrimPrefix(base, "https://") + "/tenant/"
			return doc
		}
		if _, err := DiscoverTokenEndpoint(context.Background(), c.server.Client(), issuerOf(c.server.URL, "tenant")); err != nil {
			t.Fatalf("got %v; the same issuer spelled differently should be accepted", err)
		}
	})
	t.Run("accepts a document that lists no grants", func(t *testing.T) {
		c := newControlPlane(t)
		c.doc = func(base string) map[string]any {
			doc := validDocument(base)
			delete(doc, "grant_types_supported")
			return doc
		}
		if _, err := DiscoverTokenEndpoint(context.Background(), c.server.Client(), issuerOf(c.server.URL, "tenant")); err != nil {
			t.Fatalf("got %v; want the endpoint", err)
		}
	})
	for name, tc := range map[string]struct {
		change func(base string, doc map[string]any)
		want   string
	}{
		"an issuer on another host": {
			change: func(_ string, doc map[string]any) { doc["issuer"] = "https://canonical.example.com/tenant" },
			want:   "on another host; set host to https://canonical.example.com",
		},
		"a plain HTTP issuer on the same host": {
			change: func(base string, doc map[string]any) {
				doc["issuer"] = strings.Replace(base, "https://", "http://", 1) + "/tenant"
			},
			want: "which is not on",
		},
		"another tenant's issuer": {
			change: func(base string, doc map[string]any) { doc["issuer"] = base + "/other" },
			want:   `names issuer "`,
		},
		"an issuer that is not a URL": {
			change: func(_ string, doc map[string]any) { doc["issuer"] = "tenant" },
			want:   "which is not a URL",
		},
		"an endpoint on another host": {
			change: func(_ string, doc map[string]any) {
				doc["token_endpoint"] = "https://elsewhere.example.com/oauth2/v1/token"
			},
			want: "want an https:// URL on",
		},
		"a plain HTTP endpoint": {
			change: func(base string, doc map[string]any) {
				doc["token_endpoint"] = strings.Replace(base, "https://", "http://", 1) + "/tenant/oauth2/v1/token"
			},
			want: "want an https:// URL on",
		},
		"no token exchange grant": {
			change: func(_ string, doc map[string]any) { doc["grant_types_supported"] = []string{"authorization_code"} },
			want:   "does not support token exchange",
		},
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			c := newControlPlane(t)
			c.doc = func(base string) map[string]any {
				doc := validDocument(base)
				tc.change(base, doc)
				return doc
			}
			_, err := DiscoverTokenEndpoint(context.Background(), c.server.Client(), issuerOf(c.server.URL, "tenant"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
	t.Run("reports an unknown tenant", func(t *testing.T) {
		c := newControlPlane(t)
		_, err := DiscoverTokenEndpoint(context.Background(), c.server.Client(), issuerOf(c.server.URL, "unknown"))
		if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
			t.Errorf("got %v, want a 404", err)
		}
	})
	t.Run("never follows a redirect", func(t *testing.T) {
		elsewhere := newControlPlane(t)
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.server.URL+r.URL.Path, http.StatusFound)
		}))
		defer server.Close()
		_, err := DiscoverTokenEndpoint(context.Background(), server.Client(), issuerOf(server.URL, "tenant"))
		if err == nil || !strings.Contains(err.Error(), "HTTP 302") || elsewhere.reads.Load() != 0 {
			t.Errorf("got %v after %d reads elsewhere; want an HTTP 302 error and none", err, elsewhere.reads.Load())
		}
	})
	t.Run("refuses a plain HTTP issuer", func(t *testing.T) {
		_, err := DiscoverTokenEndpoint(context.Background(), http.DefaultClient, "http://control-plane.example.com/tenant")
		if err == nil || !strings.Contains(err.Error(), "not an absolute https:// URL") {
			t.Errorf("got %v, want an HTTPS error", err)
		}
	})
}

func TestAWSWebIdentityMint(t *testing.T) {
	var jwts atomic.Int32
	c := newControlPlane(t)
	get := func(context.Context, *sts.GetWebIdentityTokenInput, ...func(*sts.Options)) (*sts.GetWebIdentityTokenOutput, error) {
		jwts.Add(1)
		return &sts.GetWebIdentityTokenOutput{WebIdentityToken: aws.String("jwt")}, nil
	}

	t.Run("finds the token endpoint once", func(t *testing.T) {
		mint := awsWebIdentityMint(AWSWebIdentity{Host: c.server.URL, Audience: "control-plane", VirtualAccount: "terraform"}, c.server.Client(), get)
		for range 2 {
			if token, _, err := mint(context.Background()); err != nil || token != "access" {
				t.Fatalf("got %q, %v; want access", token, err)
			}
		}
		if c.lookups.Load() != 1 || c.reads.Load() != 1 || c.exchanges.Load() != 2 || jwts.Load() != 2 {
			t.Errorf("made %d tenant lookups, %d discoveries, %d exchanges and %d AWS tokens; want 1, 1, 2 and 2",
				c.lookups.Load(), c.reads.Load(), c.exchanges.Load(), jwts.Load())
		}
	})

	t.Run("retries an unavailable exchange with a fresh AWS token", func(t *testing.T) {
		noRetryWait(t)
		jwts.Store(0)
		flaky := newControlPlane(t)
		flaky.unavailable.Store(1)
		mint := awsWebIdentityMint(AWSWebIdentity{Host: flaky.server.URL, Audience: "control-plane", VirtualAccount: "terraform"}, flaky.server.Client(), get)
		if token, _, err := mint(context.Background()); err != nil || token != "access" {
			t.Fatalf("got %q, %v; want access", token, err)
		}
		if flaky.exchanges.Load() != 2 || jwts.Load() != 2 {
			t.Errorf("made %d exchanges with %d AWS tokens; want 2 and 2", flaky.exchanges.Load(), jwts.Load())
		}
	})

	t.Run("asks AWS for nothing when discovery fails", func(t *testing.T) {
		jwts.Store(0)
		misdirected := newControlPlane(t)
		misdirected.doc = func(base string) map[string]any {
			doc := validDocument(base)
			doc["token_endpoint"] = "https://elsewhere.example.com/oauth2/v1/token"
			return doc
		}
		mint := awsWebIdentityMint(AWSWebIdentity{Host: misdirected.server.URL, Audience: "control-plane", VirtualAccount: "terraform"}, misdirected.server.Client(), get)
		if _, _, err := mint(context.Background()); err == nil {
			t.Fatal("got no error")
		}
		if jwts.Load() != 0 || misdirected.exchanges.Load() != 0 {
			t.Errorf("asked AWS for %d tokens and made %d exchanges; want none", jwts.Load(), misdirected.exchanges.Load())
		}
	})

	t.Run("asks AWS for nothing when the tenant lookup fails", func(t *testing.T) {
		jwts.Store(0)
		broken := newControlPlane(t)
		broken.tenant = map[string]string{}
		mint := awsWebIdentityMint(AWSWebIdentity{Host: broken.server.URL, Audience: "control-plane", VirtualAccount: "terraform"}, broken.server.Client(), get)
		if _, _, err := mint(context.Background()); err == nil {
			t.Fatal("got no error")
		}
		if jwts.Load() != 0 {
			t.Errorf("asked AWS for %d tokens, want none", jwts.Load())
		}
	})
}

// noRetryWait removes the wait between retries for the rest of the test.
func noRetryWait(t *testing.T) {
	t.Helper()
	old := retryWait
	retryWait = func(int) time.Duration { return 0 }
	t.Cleanup(func() { retryWait = old })
}

func TestLoginRequestsRetryTransientFailures(t *testing.T) {
	noRetryWait(t)
	failing := func(t *testing.T, status int, failures int32) (*httptest.Server, *atomic.Int32) {
		var calls atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) <= failures {
				w.WriteHeader(status)
				return
			}
			_, _ = w.Write([]byte(`{"tenant_name":"tenant"}`))
		}))
		t.Cleanup(server.Close)
		return server, &calls
	}
	t.Run("retries an unavailable control plane", func(t *testing.T) {
		server, calls := failing(t, http.StatusServiceUnavailable, 2)
		if got, err := LookupTenant(context.Background(), server.Client(), server.URL); err != nil || got != "tenant" || calls.Load() != 3 {
			t.Errorf("got %q, %v after %d calls; want tenant after 3", got, err, calls.Load())
		}
	})
	t.Run("gives up after the last retry", func(t *testing.T) {
		server, calls := failing(t, http.StatusBadGateway, 100)
		_, err := LookupTenant(context.Background(), server.Client(), server.URL)
		if err == nil || !strings.Contains(err.Error(), "HTTP 502") || calls.Load() != maxRetries+1 {
			t.Errorf("got %v after %d calls; want an HTTP 502 error after %d", err, calls.Load(), maxRetries+1)
		}
	})
	t.Run("does not retry a refusal", func(t *testing.T) {
		server, calls := failing(t, http.StatusForbidden, 100)
		if _, err := LookupTenant(context.Background(), server.Client(), server.URL); err == nil || calls.Load() != 1 {
			t.Errorf("got %v after %d calls; want one HTTP 403", err, calls.Load())
		}
	})
}

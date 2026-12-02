package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	c := New(server.URL, server.Client(), func(context.Context) (string, error) { return "secret-token", nil }, "test")
	c.backoff = func(int) time.Duration { return 0 }
	return c
}

func TestFindVirtualAccountMatchesTheExactName(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			t.Errorf("missing bearer token")
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		var data []VirtualAccount
		// the first page is full of longer names the search also matches
		if offset == 0 {
			for i := range pageSize {
				data = append(data, VirtualAccount{ID: fmt.Sprint(i), Manifest: VirtualAccountManifest{Name: fmt.Sprintf("app-%d", i)}})
			}
		} else {
			data = append(data, VirtualAccount{ID: "wanted", Manifest: VirtualAccountManifest{Name: "app"}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	})

	got, err := c.FindVirtualAccount(context.Background(), "app")
	if err != nil || got == nil || got.ID != "wanted" {
		t.Fatalf("got %+v, %v; want the account on the second page", got, err)
	}
}

func TestFindRoleBindingReturnsNilWhenMissing(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"1","name":"other"}],"pagination":{"total":1}}`))
	})
	got, err := c.FindRoleBinding(context.Background(), "app")
	if err != nil || got != nil {
		t.Fatalf("got %+v, %v; want nil", got, err)
	}
}

func TestApplySendsTheManifest(t *testing.T) {
	var body map[string]any
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/api/svc/v1/apply" {
			t.Errorf("got %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
	})
	err := c.ApplyVirtualAccount(context.Background(), VirtualAccountManifest{Name: "app", OwnedBy: &OwnedBy{Team: "platform"}})
	if err != nil {
		t.Fatal(err)
	}
	manifest := body["manifest"].(map[string]any)
	if manifest["type"] != "virtual-account" || manifest["name"] != "app" || body["dryRun"] != false {
		t.Errorf("unexpected body %v", body)
	}
	if owner := manifest["ownedBy"].(map[string]any); owner["team"] != "platform" {
		t.Errorf("unexpected owner %v", owner)
	}
}

func TestRetriesThrottledRequests(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	})
	if _, err := c.FindVirtualAccount(context.Background(), "app"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Errorf("made %d calls, want 3", calls.Load())
	}
}

func TestDoesNotRetryClientErrors(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"no such account"}`))
	})
	err := c.DeleteVirtualAccount(context.Background(), "id")
	if !IsNotFound(err) || calls.Load() != 1 {
		t.Fatalf("got %v after %d calls; want one 404", err, calls.Load())
	}
	if !strings.Contains(err.Error(), "no such account") {
		t.Errorf("got %v, want the control plane's message", err)
	}
}

func TestErrorsNeverIncludeTheToken(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"token secret-token may not do this"}`))
	})
	err := c.DeleteRoleBinding(context.Background(), "id")
	if err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("got %v, want an error without the token", err)
	}
}

func TestAPICallsNeverFollowRedirects(t *testing.T) {
	var followed atomic.Bool
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Store(true) }))
	defer elsewhere.Close()
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusFound)
	})
	err := c.DeleteVirtualAccount(context.Background(), "id")
	var status *StatusError
	if !errors.As(err, &status) || status.Status != http.StatusFound {
		t.Fatalf("got %v; want the redirect as an HTTP 302 error", err)
	}
	if followed.Load() {
		t.Error("the redirect was followed, resending the bearer token")
	}
}

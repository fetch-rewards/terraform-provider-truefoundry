package provider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/fetch-rewards/terraform-provider-truefoundry/internal/client"
)

const fakeToken = "fake-token"

// fakeControlPlane keeps virtual accounts and role bindings in memory behind the control plane API.
type fakeControlPlane struct {
	server *httptest.Server

	mu       sync.Mutex
	nextID   int
	accounts map[string]client.VirtualAccount
	bindings map[string]client.RoleBinding
}

func newFakeControlPlane(t *testing.T) *fakeControlPlane {
	t.Helper()
	f := &fakeControlPlane{accounts: map[string]client.VirtualAccount{}, bindings: map[string]client.RoleBinding{}}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeControlPlane) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+fakeToken {
		http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/svc/v1/virtual-accounts":
		query := r.URL.Query().Get("nameSearchQuery")
		data := []client.VirtualAccount{}
		for _, a := range f.accounts {
			if strings.Contains(a.Manifest.Name, query) {
				data = append(data, a)
			}
		}
		writeJSON(w, map[string]any{"data": data})
	case r.Method == http.MethodGet && r.URL.Path == "/api/svc/v1/role-bindings":
		name := r.URL.Query().Get("name")
		data := []client.RoleBinding{}
		for _, b := range f.bindings {
			if b.Name == name {
				data = append(data, b)
			}
		}
		writeJSON(w, map[string]any{"data": data, "pagination": map[string]int{"total": len(data)}})
	case r.Method == http.MethodPut && r.URL.Path == "/api/svc/v1/apply":
		f.apply(w, r)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/svc/v1/virtual-accounts/"):
		f.delete(w, f.accounts, strings.TrimPrefix(r.URL.Path, "/api/svc/v1/virtual-accounts/"))
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/svc/v1/role-bindings/"):
		f.delete(w, f.bindings, strings.TrimPrefix(r.URL.Path, "/api/svc/v1/role-bindings/"))
	default:
		http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
	}
}

func (f *fakeControlPlane) apply(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	var kind struct {
		Type string `json:"type"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || json.Unmarshal(body.Manifest, &kind) != nil {
		http.Error(w, `{"message":"bad request"}`, http.StatusBadRequest)
		return
	}
	switch kind.Type {
	case "virtual-account":
		var m client.VirtualAccountManifest
		_ = json.Unmarshal(body.Manifest, &m)
		id := f.idOf(m.Name, func(id string) bool { return f.accounts[id].Manifest.Name == m.Name }, f.accountIDs())
		f.accounts[id] = client.VirtualAccount{ID: id, Manifest: m}
	case "role-binding":
		var m client.RoleBindingManifest
		_ = json.Unmarshal(body.Manifest, &m)
		id := f.idOf(m.Name, func(id string) bool { return f.bindings[id].Name == m.Name }, f.bindingIDs())
		f.bindings[id] = client.RoleBinding{ID: id, Name: m.Name, Manifest: m}
	default:
		http.Error(w, `{"message":"unknown type"}`, http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{})
}

// idOf returns the id of the object named name, or a new id. An apply replaces by name.
func (f *fakeControlPlane) idOf(name string, named func(id string) bool, ids []string) string {
	for _, id := range ids {
		if named(id) {
			return id
		}
	}
	f.nextID++
	return fmt.Sprintf("id%d", f.nextID)
}

func (f *fakeControlPlane) accountIDs() []string {
	ids := []string{}
	for id := range f.accounts {
		ids = append(ids, id)
	}
	return ids
}

func (f *fakeControlPlane) bindingIDs() []string {
	ids := []string{}
	for id := range f.bindings {
		ids = append(ids, id)
	}
	return ids
}

func (f *fakeControlPlane) delete(w http.ResponseWriter, objects any, id string) {
	switch m := objects.(type) {
	case map[string]client.VirtualAccount:
		if _, ok := m[id]; !ok {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		delete(m, id)
	case map[string]client.RoleBinding:
		if _, ok := m[id]; !ok {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		delete(m, id)
	}
	writeJSON(w, map[string]any{})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// account returns the virtual account named name.
func (f *fakeControlPlane) account(name string) (client.VirtualAccount, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.accounts {
		if a.Manifest.Name == name {
			return a, true
		}
	}
	return client.VirtualAccount{}, false
}

// binding returns the role binding named name.
func (f *fakeControlPlane) binding(name string) (client.RoleBinding, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range f.bindings {
		if b.Name == name {
			return b, true
		}
	}
	return client.RoleBinding{}, false
}

// put stores an object as if someone outside Terraform created it.
func (f *fakeControlPlane) putAccount(m client.VirtualAccountManifest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	id := fmt.Sprintf("id%d", f.nextID)
	f.accounts[id] = client.VirtualAccount{ID: id, Manifest: m}
}

// removeAccount deletes an account as if someone outside Terraform removed it.
func (f *fakeControlPlane) removeAccount(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, a := range f.accounts {
		if a.Manifest.Name == name {
			delete(f.accounts, id)
		}
	}
}

func (f *fakeControlPlane) empty() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.accounts) == 0 && len(f.bindings) == 0
}

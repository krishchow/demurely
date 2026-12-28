package demurely

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestVault(t *testing.T) {
	b, e := os.ReadFile("conformance/vault.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		Name, Ref, Sent, Value string
		Env, Login             map[string]string
		Replies                map[string][2]any
		Timeout                float64
		Error                  Code
	}
	if e = json.Unmarshal(b, &cases); e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	if e = os.WriteFile(filepath.Join(dir, "secret-id"), []byte("s3cret\n"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			var tokens []string
			var login map[string]string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				tokens = append(tokens, q.Header.Get("X-Vault-Token"))
				if q.Method == "POST" {
					b, _ := io.ReadAll(q.Body)
					_ = json.Unmarshal(b, &login)
				}
				reply, ok := c.Replies[q.Method+" "+q.URL.Path]
				if !ok {
					reply = [2]any{500.0, nil}
				}
				status := int(reply[0].(float64))
				if status == 0 {
					time.Sleep(time.Second)
					return
				}
				if status == 307 {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(status)
				if reply[1] == nil {
					_, _ = w.Write([]byte("oops"))
				} else {
					_ = json.NewEncoder(w).Encode(reply[1])
				}
			}))
			defer server.Close()
			for _, name := range []string{"VAULT_TOKEN", "VAULT_ROLE_ID", "VAULT_SECRET_ID"} {
				t.Setenv(name, "")
			}
			t.Setenv("VAULT_ADDR", server.URL+"/")
			t.Setenv("CREDENTIALS_DIRECTORY", dir)
			for name, value := range c.Env {
				t.Setenv(name, value)
			}
			if c.Ref == "" {
				c.Ref = "vault://secret/app#token"
			}
			r := Resolver{AllowedSchemes: []string{"vault", "systemd"}, Timeout: time.Duration(c.Timeout * float64(time.Second))}
			value, e := r.Resolve(context.Background(), c.Ref)
			if c.Error != "" {
				if e != c.Error {
					t.Fatalf("got %v", e)
				}
				return
			}
			if e != nil || value != c.Value || tokens[len(tokens)-1] != c.Sent {
				t.Fatalf("got %q, %v, token %v", value, e, tokens)
			}
			if c.Login != nil && !reflect.DeepEqual(login, c.Login) {
				t.Fatalf("logged in with %v", login)
			}
		})
	}
}

func TestVaultServer(t *testing.T) {
	ref := os.Getenv("TEST_VAULT")
	if ref == "" {
		t.Skip("external integration")
	}
	v, e := (Resolver{AllowedSchemes: []string{"vault"}}).Resolve(context.Background(), ref)
	if e != nil || v != "demo" {
		t.Fatal(e)
	}
}

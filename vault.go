package demurely

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
)

var vaultAddress = regexp.MustCompile(`^https?://[A-Za-z0-9.:\[\]-]+$`)
var printable = regexp.MustCompile(`^[\x21-\x7e]*$`)

// setting reads VAULT_TOKEN and the like, which may themselves be references.
func (r Resolver) setting(ctx context.Context, name string) (string, error) {
	value := os.Getenv(name)
	if m := scheme.FindStringSubmatch(value); m != nil {
		if !slices.Contains([]string{"env", "file", "systemd"}, m[1]) {
			return "", AuthenticationRequired
		}
		var e error
		if value, e = r.Resolve(ctx, value); e != nil {
			return "", e
		}
	}
	value = strings.TrimRight(value, "\r\n")
	if !printable.MatchString(value) {
		return "", AuthenticationRequired
	}
	return value, nil
}

func vaultCall(ctx context.Context, method, url, token string, body []byte, refused map[int]Code, out any) error {
	req, e := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if e != nil {
		return ProviderUnavailable
	}
	req.Header.Set("X-Vault-Request", "true")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true}, // no proxy
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	reply, e := client.Do(req)
	if e != nil {
		return ProviderUnavailable
	}
	defer reply.Body.Close()
	if reply.StatusCode == 501 || reply.StatusCode == 503 {
		return StoreLocked
	}
	if code, ok := refused[reply.StatusCode]; ok {
		return code
	}
	if reply.StatusCode != 200 {
		return ProviderUnavailable
	}
	b, e := io.ReadAll(reply.Body)
	if e != nil || json.Unmarshal(b, out) != nil {
		return ProviderUnavailable
	}
	return nil
}

// vault reads one field of a KV v2 secret from Vault or OpenBao.
func (r Resolver) vault(ctx context.Context, target string) ([]byte, error) {
	address := strings.TrimSuffix(os.Getenv("VAULT_ADDR"), "/")
	if !vaultAddress.MatchString(address) {
		return nil, ProviderUnavailable
	}
	token, e := r.setting(ctx, "VAULT_TOKEN")
	if e != nil {
		return nil, e
	}
	if token == "" {
		role, e := r.setting(ctx, "VAULT_ROLE_ID")
		if e != nil {
			return nil, e
		}
		secret, e := r.setting(ctx, "VAULT_SECRET_ID")
		if e != nil {
			return nil, e
		}
		if role == "" || secret == "" {
			return nil, AuthenticationRequired
		}
		body, _ := json.Marshal(map[string]string{"role_id": role, "secret_id": secret})
		var login struct {
			Auth struct {
				ClientToken string `json:"client_token"`
			}
		}
		e = vaultCall(ctx, "POST", address+"/v1/auth/approle/login", "", body,
			map[int]Code{400: AuthenticationRequired, 403: AuthenticationRequired}, &login)
		if e != nil {
			return nil, e
		}
		if token = login.Auth.ClientToken; token == "" {
			return nil, ProviderUnavailable
		}
	}
	path, field, _ := strings.Cut(target, "#")
	mount, path, _ := strings.Cut(path, "/")
	var secret struct {
		Data struct{ Data map[string]any }
	}
	e = vaultCall(ctx, "GET", address+"/v1/"+mount+"/data/"+path, token, nil,
		map[int]Code{403: PermissionDenied, 404: SecretNotFound}, &secret)
	if e != nil {
		return nil, e
	}
	value, ok := secret.Data.Data[field]
	if !ok {
		return nil, SecretNotFound
	}
	text, ok := value.(string)
	if !ok {
		return nil, InvalidEncoding
	}
	return []byte(text), nil
}

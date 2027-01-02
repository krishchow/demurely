// Package demurely resolves secret references from trusted configuration.
package demurely

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

type Code string

func (c Code) Error() string { return string(c) }

type Provider func(context.Context, string) ([]byte, error)
type Resolver struct {
	AllowedSchemes, FileRoots, ValsBackends []string
	Providers                               map[string]Provider
	Strict, Override                        bool
	Timeout                                 time.Duration
	opAccount                               string
}

func Resolve(ctx context.Context, ref string) (string, error) { return Resolver{}.Resolve(ctx, ref) }
func ResolveBytes(ctx context.Context, ref string) ([]byte, error) {
	return Resolver{}.ResolveBytes(ctx, ref)
}
func (r Resolver) Resolve(ctx context.Context, ref string) (string, error) {
	b, err := r.ResolveBytes(ctx, ref)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(b) {
		return "", InvalidEncoding
	}
	return string(b), nil
}

func ioError(e error) error {
	if errors.Is(e, os.ErrNotExist) {
		return SecretNotFound
	}
	if errors.Is(e, os.ErrPermission) {
		return PermissionDenied
	}
	return ProviderUnavailable
}

func read(path string, roots []string) ([]byte, error) {
	if !filepath.IsAbs(path) || slices.Contains(strings.Split(filepath.FromSlash(path), string(filepath.Separator)), "..") || strings.HasPrefix(filepath.ToSlash(path), "//") {
		return nil, InvalidReference
	}
	actual, e := filepath.EvalSymlinks(path)
	if e != nil {
		return nil, ioError(e)
	}
	for _, root := range roots {
		base, e := filepath.EvalSymlinks(root)
		if e != nil {
			continue
		}
		rel, e := filepath.Rel(base, actual)
		if e != nil || !filepath.IsLocal(rel) {
			continue
		}
		info, e := os.Stat(actual)
		if e != nil {
			return nil, ioError(e)
		}
		if !info.Mode().IsRegular() {
			return nil, InvalidReference
		}
		b, e := os.ReadFile(actual)
		if e != nil {
			return nil, ioError(e)
		}
		return b, nil
	}
	return nil, PermissionDenied
}

func (r Resolver) ResolveBytes(ctx context.Context, ref string) ([]byte, error) {
	m := scheme.FindStringSubmatch(ref)
	if m == nil || strings.ContainsAny(ref, "\x00\r\n") {
		return nil, InvalidReference
	}
	key, target := m[1], ref[len(m[0]):]
	if strings.HasPrefix(key, "ref+") {
		key = "ref+"
	}
	p := patterns[key]
	custom := r.Providers[key]
	if p == nil && custom == nil {
		return nil, UnsupportedProvider
	}
	if target == "" || p != nil && !p.MatchString(target) {
		return nil, InvalidReference
	}
	allowed := r.AllowedSchemes
	if allowed == nil {
		allowed = defaults
	}
	if !slices.Contains(allowed, key) {
		return nil, PermissionDenied
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout * time.Second
		if key == "op-cli" {
			timeout = opTimeout * time.Second
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if ctx.Err() != nil {
		return nil, ResolutionTimeout
	}
	if custom != nil {
		b, e := custom(ctx, target)
		if ctx.Err() != nil {
			return nil, ResolutionTimeout
		}
		if e != nil {
			return nil, ProviderUnavailable
		}
		return b, nil
	}
	switch key {
	case "env":
		v, ok := os.LookupEnv(target)
		if !ok {
			return nil, SecretNotFound
		}
		return []byte(v), nil
	case "systemd":
		dir := os.Getenv("CREDENTIALS_DIRECTORY")
		if dir == "" {
			return nil, ProviderUnavailable
		}
		path := filepath.Join(dir, target)
		if info, e := os.Lstat(path); e == nil && info.Mode()&os.ModeSymlink != 0 {
			return nil, PermissionDenied
		}
		return read(path, []string{dir})
	case "file":
		if runtime.GOOS == "windows" {
			target = target[1:]
		}
		return read(filepath.FromSlash(target), r.FileRoots)
	case "keyring":
		return native(ctx, target)
	case "op-cli":
		return opCLI(ctx, target, r.opAccount)
	case "vault":
		b, e := r.vault(ctx, target)
		if ctx.Err() != nil {
			return nil, ResolutionTimeout
		}
		return b, e
	}
	if key == "op" {
		ref = "ref+" + ref
	}
	backend := strings.TrimPrefix(m[1], "ref+")
	if !slices.Contains(r.ValsBackends, backend) || strings.Contains(target, "ref+") {
		return nil, PermissionDenied
	}
	if backend == "op" && os.Getenv("OP_SERVICE_ACCOUNT_TOKEN") == "" {
		return nil, AuthenticationRequired
	}
	cmd := exec.CommandContext(ctx, "vals", "get", "-s", ref)
	cmd.WaitDelay = time.Second
	b, e := cmd.Output()
	if ctx.Err() != nil {
		return nil, ResolutionTimeout
	}
	if errors.Is(e, exec.ErrNotFound) {
		return nil, DependencyMissing
	}
	if e != nil {
		return nil, ProviderUnavailable
	}
	return b, nil
}

var comment = regexp.MustCompile("(^|[ \\t]+)#")

func Parse(text string) (map[string]string, error) {
	if !utf8.ValidString(text) {
		return nil, InvalidEncoding
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := map[string]string{}
	for n := 0; n < len(lines); n++ {
		line := lines[n]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := assignment.FindStringSubmatch(line)
		if m == nil || strings.ContainsRune(line, 0) {
			return nil, InvalidReference
		}
		raw := line[len(m[0]):]
		if len(raw) == 0 || raw[0] != '\'' && raw[0] != '"' {
			out[m[2]] = strings.TrimSpace(comment.Split(raw, 2)[0])
			continue
		}
		q := raw[0]
		var b strings.Builder
		for i := 1; ; i++ {
			if i == len(raw) {
				n++
				if n >= len(lines) {
					return nil, InvalidReference
				}
				b.WriteByte('\n')
				raw = lines[n]
				i = -1
				continue
			}
			if raw[i] == q {
				tail := strings.TrimSpace(raw[i+1:])
				if tail != "" && !strings.HasPrefix(tail, "#") {
					return nil, InvalidReference
				}
				break
			}
			if raw[i] == '\\' && i+1 < len(raw) && (raw[i+1] == q || raw[i+1] == '\\') {
				i++
			}
			b.WriteByte(raw[i])
		}
		out[m[2]] = b.String()
	}
	return out, nil
}

type Dotenv struct {
	r       Resolver
	entries map[string]string
}

func (r Resolver) Open(path string) (*Dotenv, error) {
	if path == "" {
		path = ".env"
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, ioError(e)
	}
	values, e := Parse(string(b))
	if e != nil {
		return nil, e
	}
	return &Dotenv{r, values}, nil
}
func (d *Dotenv) Get(ctx context.Context, k string) (string, error) {
	v, ok := d.entries[k]
	if !ok {
		return "", SecretNotFound
	}
	if current, set := os.LookupEnv(k); set && !d.r.Override {
		return current, nil
	}
	m := scheme.FindStringSubmatch(v)
	if m != nil && (d.r.Strict || patterns[m[1]] != nil || strings.HasPrefix(m[1], "ref+") || d.r.Providers[m[1]] != nil) {
		r := d.r
		if _, set := os.LookupEnv("OP_ACCOUNT"); !set || r.Override {
			r.opAccount = d.entries["OP_ACCOUNT"]
		}
		var e error
		v, e = r.Resolve(ctx, v)
		if e != nil {
			return "", e
		}
	}
	if strings.ContainsRune(v, 0) {
		return "", InvalidEncoding
	}
	return v, nil
}
func (r Resolver) DotenvValues(ctx context.Context, path string) (map[string]string, error) {
	d, e := r.Open(path)
	if e != nil {
		return nil, e
	}
	values := map[string]string{}
	for k := range d.entries {
		v, e := d.Get(ctx, k)
		if e != nil {
			return nil, e
		}
		values[k] = v
	}
	return values, nil
}
func (r Resolver) LoadDotenv(ctx context.Context, path string) error {
	values, e := r.DotenvValues(ctx, path)
	if e != nil {
		return e
	}
	for k, v := range values {
		if os.Setenv(k, v) != nil {
			return ProviderUnavailable
		}
	}
	return nil
}
func LoadDotenv(ctx context.Context, path string) error { return Resolver{}.LoadDotenv(ctx, path) }
func DotenvValues(ctx context.Context, path string) (map[string]string, error) {
	return Resolver{}.DotenvValues(ctx, path)
}

package demurely

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestOpCLI(t *testing.T) {
	b, e := os.ReadFile("conformance/op_cli.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		Name, Ref, Read, Stdout, Stderr, Sleep, Value string
		Error                                         Code
		Timeout                                       float64
		Missing                                       bool
	}
	if e = json.Unmarshal(b, &cases); e != nil {
		t.Fatal(e)
	}
	here, e := filepath.Abs("conformance")
	if e != nil {
		t.Fatal(e)
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			dir := t.TempDir()
			args := filepath.Join(dir, "args")
			path := here
			if c.Missing {
				path = dir
			}
			if c.Ref == "" {
				c.Ref = "op-cli://vault/item/field"
			}
			if c.Read == "" {
				c.Read = "op://vault/item/field"
			}
			t.Setenv("PATH", path)
			t.Setenv("FAKE_OP_ARGS", args)
			t.Setenv("FAKE_OP_STDOUT", c.Stdout)
			t.Setenv("FAKE_OP_STDERR", c.Stderr)
			t.Setenv("FAKE_OP_SLEEP", c.Sleep)
			r := Resolver{AllowedSchemes: []string{"op-cli"}, Timeout: time.Duration(c.Timeout * float64(time.Second))}
			v, e := r.Resolve(context.Background(), c.Ref)
			if c.Error != "" && e != c.Error || c.Error == "" && (e != nil || v != c.Value) {
				t.Fatalf("got %q, %v", v, e)
			}
			if c.Missing {
				return
			}
			got, e := os.ReadFile(args)
			want := []string{"read", "--no-newline", "--cache=false", "--format", "human-readable", c.Read}
			if e != nil || !reflect.DeepEqual(strings.Split(strings.TrimSpace(string(got)), "\n"), want) {
				t.Fatalf("ran op with %q", got)
			}
		})
	}
}

func TestOpAndOpCLIAreSeparate(t *testing.T) {
	for ref, scheme := range map[string]string{"op://a/b/c": "op-cli", "op-cli://a/b/c": "op"} {
		r := Resolver{AllowedSchemes: []string{scheme}, ValsBackends: []string{"op"}}
		if _, e := r.Resolve(context.Background(), ref); e != PermissionDenied {
			t.Fatal(ref, e)
		}
	}
}

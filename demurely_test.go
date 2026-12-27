package demurely

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestConformance(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	t.Setenv("DM_SAMPLE", "snow 雪")
	t.Setenv("DM_EMPTY", "")
	b, e := os.ReadFile("conformance/cases.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		Input  string
		Values map[string]string
		Error  Code
	}
	if e = json.Unmarshal(b, &cases); e != nil {
		t.Fatal(e)
	}
	write := func(name, content string) {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("token", "line\n")
	write("bytes", "\xff")
	ctx := context.Background()
	for i, c := range cases {
		write("vars", c.Input)
		values, e := (Resolver{Override: true}).DotenvValues(ctx, filepath.Join(dir, "vars"))
		if c.Error != "" {
			if e != c.Error {
				t.Errorf("case %d got %v", i, e)
			}
		} else if e != nil || !reflect.DeepEqual(values, c.Values) {
			t.Errorf("case %d failed: %v", i, e)
		}
	}
	if os.Getenv("TEST_VALS") != "" {
		v, e := (Resolver{AllowedSchemes: []string{"ref+"}, ValsBackends: []string{"echo"}}).Resolve(ctx, "ref+echo://demo")
		if e != nil || v != "demo" {
			t.Fatal(e)
		}
	}
}

func TestPolicy(t *testing.T) {
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "")
	r := Resolver{AllowedSchemes: []string{"op"}, ValsBackends: []string{"op"}}
	if _, e := r.Resolve(context.Background(), "op://a/b/c"); e != AuthenticationRequired {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := Resolve(ctx, "env://PATH"); e != ResolutionTimeout {
		t.Fatal(e)
	}
}

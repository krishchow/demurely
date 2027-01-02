package demurely

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

// opCLI reads one 1Password field with the signed-in op command.
func opCLI(ctx context.Context, target, account string) ([]byte, error) {
	ref := "op://" + target
	cmd := exec.CommandContext(ctx, "op", "read", "--no-newline", "--cache=false", "--format", "human-readable", ref)
	cmd.WaitDelay = time.Second
	if account != "" {
		cmd.Env = append(os.Environ(), "OP_ACCOUNT="+account)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, e := cmd.Output()
	if ctx.Err() != nil {
		return nil, ResolutionTimeout
	}
	if errors.Is(e, exec.ErrNotFound) {
		return nil, DependencyMissing
	}
	if e == nil {
		return b, nil
	}
	message := strings.ToLower(strings.ReplaceAll(stderr.String(), ref, ""))
	for _, known := range opErrors {
		if known.match.MatchString(message) {
			return nil, known.code
		}
	}
	return nil, ProviderUnavailable
}

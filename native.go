//go:build keyring

package demurely

import (
	"context"
	"errors"
	"github.com/zalando/go-keyring"
	"strings"
)

func native(ctx context.Context, target string) ([]byte, error) {
	service, user, _ := strings.Cut(target, "/")
	type result struct {
		value string
		err   error
	}
	done := make(chan result, 1)
	go func() { v, e := keyring.Get(service, user); done <- result{v, e} }()
	select {
	case <-ctx.Done():
		return nil, ResolutionTimeout
	case r := <-done:
		if errors.Is(r.err, keyring.ErrNotFound) {
			return nil, SecretNotFound
		}
		if r.err != nil {
			return nil, ProviderUnavailable
		}
		return []byte(r.value), nil
	}
}

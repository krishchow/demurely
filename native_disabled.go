//go:build !keyring

package demurely

import "context"

func native(context.Context, string) ([]byte, error) { return nil, DependencyMissing }

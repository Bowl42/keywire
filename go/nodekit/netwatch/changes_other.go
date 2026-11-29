//go:build !darwin && !dragonfly && !freebsd && !netbsd && !openbsd && !linux && !windows

package netwatch

import "context"

func changes(context.Context) (<-chan struct{}, error) { return nil, ErrUnsupported }

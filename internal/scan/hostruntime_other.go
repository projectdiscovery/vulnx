//go:build !linux && !darwin

package scan

import "context"

func collectHostRuntime(ctx context.Context, r *Runtime) {
	r.Status = "unavailable"
	r.Scope = "runtime collection is not supported on this operating system"
}

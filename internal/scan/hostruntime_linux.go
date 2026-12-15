package scan

import "context"

func collectHostRuntime(ctx context.Context, r *Runtime) {
	collectRuntimeProc(ctx, r, "/proc", runtimeProcFiles())
}

package main

import (
	"context"
	"log/slog"
)

func lockMemory(ctx context.Context, logger *slog.Logger) {
	if err := mlockall(); err != nil {
		logger.WarnContext(ctx, "memory is not locked, so secrets in memory can be paged to swap", "error", err)

		return
	}

	logger.InfoContext(ctx, "memory locked")
}

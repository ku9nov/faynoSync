package utils

import (
	"context"
	"time"
)

const detachedWorkTimeout = 2 * time.Minute

// DetachedContext keeps the work that follows a committed change (caches, feeds, storage) running when the
// client hangs up: stopped halfway, it would leave them describing the state before the change.
func DetachedContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), detachedWorkTimeout)
}

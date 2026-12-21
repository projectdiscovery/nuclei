package core

import (
	"context"
	"fmt"
	"sync"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	syncutil "github.com/projectdiscovery/utils/sync"
)

// WorkPool implements an execution pool for executing different
// types of task with different concurrency requirements.
//
// It also allows Configuration of such requirements. This is used
// for per-module like separate headless concurrency etc.
type WorkPool struct {
	Headless *syncutil.AdaptiveWaitGroup
	Default  *syncutil.AdaptiveWaitGroup

	// mu guards both the desired config and ownership of the resize. A
	// dispatcher that finds a resize running only publishes its config.
	mu       sync.Mutex
	config   WorkPoolConfig
	resizing bool
}

// WorkPoolConfig is the configuration for work pool
type WorkPoolConfig struct {
	// InputConcurrency is the concurrency for inputs values.
	InputConcurrency int
	// TypeConcurrency is the concurrency for the request type templates.
	TypeConcurrency int
	// HeadlessInputConcurrency is the concurrency for headless inputs values.
	HeadlessInputConcurrency int
	// TypeConcurrency is the concurrency for the headless request type templates.
	HeadlessTypeConcurrency int
}

// NewWorkPool returns a new WorkPool instance
func NewWorkPool(config WorkPoolConfig) *WorkPool {
	return &WorkPool{
		config:   config,
		Headless: newPool(config.HeadlessTypeConcurrency),
		Default:  newPool(config.TypeConcurrency),
	}
}

// newPool returns a pool of size, or of one when size is below 1.
// syncutil.New returns a nil pool for a size below 1, which the scan would
// dereference.
func newPool(size int) *syncutil.AdaptiveWaitGroup {
	size = max(size, 1)

	pool, err := syncutil.New(syncutil.WithSize(size))
	if err != nil {
		// The size is at least 1, so this cannot happen. Stopping here beats
		// handing the scan a nil pool.
		panic(fmt.Sprintf("could not create work pool of size %d: %s", size, err))
	}

	return pool
}

// Wait waits for all the work pool wait groups to finish
func (w *WorkPool) Wait() {
	w.Default.Wait()
	w.Headless.Wait()
}

// InputConcurrency is the input concurrency a template type runs with, at least
// one, as the pool newPool builds for it is. A caller that already holds a slot
// of this pool reads the size this way: refreshing the pool there would make a
// shrinking resize wait for the slot the caller holds, and the scan would stop
// until its context was cancelled.
func (w *WorkPool) InputConcurrency(templateType types.ProtocolType) int {
	w.mu.Lock()
	count := w.config.InputConcurrency
	if templateType == types.HeadlessProtocol {
		count = w.config.HeadlessInputConcurrency
	}
	w.mu.Unlock()

	return max(count, 1)
}

// InputPool returns a work pool for an input type
func (w *WorkPool) InputPool(templateType types.ProtocolType) *syncutil.AdaptiveWaitGroup {
	w.mu.Lock()
	count := w.config.InputConcurrency
	if templateType == types.HeadlessProtocol {
		count = w.config.HeadlessInputConcurrency
	}
	w.mu.Unlock()

	return newPool(count)
}

func (w *WorkPool) RefreshWithConfig(config WorkPoolConfig) {
	w.RefreshWithConfigContext(context.Background(), config)
}

func (w *WorkPool) RefreshWithConfigContext(ctx context.Context, config WorkPoolConfig) {
	w.mu.Lock()
	w.config = config
	w.mu.Unlock()

	w.Refresh(ctx)
}

func (w *WorkPool) Refresh(ctx context.Context) {
	w.mu.Lock()
	if w.resizing {
		w.mu.Unlock()
		return
	}
	w.resizing = true

	for {
		config := w.config
		w.mu.Unlock()
		w.resize(ctx, config)
		cancelled := ctx.Err() != nil
		w.mu.Lock()

		// Decide whether to stop and release resize ownership under the
		// same lock. A newer dispatcher can either hand its configuration
		// to this owner or take ownership itself, but not fall in between.
		if cancelled || w.config == config {
			w.resizing = false
			w.mu.Unlock()
			return
		}
	}
}

// resize sets both pools to the sizes in config.
func (w *WorkPool) resize(ctx context.Context, config WorkPoolConfig) {
	// newPool sized the pools to at least 1, so compare against the same bound.
	typeConcurrency := max(config.TypeConcurrency, 1)
	headlessTypeConcurrency := max(config.HeadlessTypeConcurrency, 1)

	if w.Default.Size != typeConcurrency {
		err := w.Default.Resize(ctx, typeConcurrency)
		if err != nil {
			gologger.Warning().Msgf("Could not resize workpool: %s\n", err)
		}
	}

	if w.Headless.Size != headlessTypeConcurrency {
		err := w.Headless.Resize(ctx, headlessTypeConcurrency)
		if err != nil {
			gologger.Warning().Msgf("Could not resize workpool: %s\n", err)
		}
	}
}

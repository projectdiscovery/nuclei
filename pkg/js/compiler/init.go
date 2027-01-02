package compiler

import (
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// jsprotocolInit

var (
	PoolingJsVmConcurrency  = 100
	NonPoolingVMConcurrency = 20
	m                       sync.Mutex
	poolingMu               sync.RWMutex
)

// GetPoolingJsVmConcurrency returns the number of pooled javascript runtimes
// that may run at once. Use it, not PoolingJsVmConcurrency, whenever the value
// can change while scans run (the HTTP API changes it).
func GetPoolingJsVmConcurrency() int {
	poolingMu.RLock()
	defer poolingMu.RUnlock()
	return PoolingJsVmConcurrency
}

// SetPoolingJsVmConcurrency changes the number of pooled javascript runtimes
// that may run at once; running scans pick it up on their next admission.
func SetPoolingJsVmConcurrency(n int) {
	poolingMu.Lock()
	defer poolingMu.Unlock()
	PoolingJsVmConcurrency = n
}

// Init initializes the javascript protocol
func Init(opts *types.Options) error {
	m.Lock()
	defer m.Unlock()

	// 100 is reasonable default. Size from a local copy: writing it back to
	// the caller's options would mutate a struct shared with other engines.
	concurrency := opts.JsConcurrency
	if concurrency < 100 {
		concurrency = 100
	}
	SetPoolingJsVmConcurrency(concurrency - NonPoolingVMConcurrency)
	return nil
}

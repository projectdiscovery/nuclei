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
)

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
	PoolingJsVmConcurrency = concurrency - NonPoolingVMConcurrency
	return nil
}

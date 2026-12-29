package globalmatchers

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

func TestReadsSearchesEveryGlobalMatcher(t *testing.T) {
	var unset *Storage
	require.False(t, unset.Reads("raw_body"))

	storage := New()
	storage.AddOperator(&Item{Operators: []*operators.Operators{{Matchers: []*matchers.Matcher{{Part: "body"}}}}})
	require.False(t, storage.Reads("raw_body", "raw_response"))

	storage.AddOperator(&Item{Operators: []*operators.Operators{{Matchers: []*matchers.Matcher{{Part: "raw_body"}}}}})
	require.True(t, storage.Reads("raw_body", "raw_response"))
}

// The loader compiles templates concurrently, and every template with global
// matchers adds itself to this storage from its own goroutine while the others
// add and the scan reads. The storage has to keep every one of them, and the
// race detector has to stay quiet.
func TestStorageKeepsEveryConcurrentlyAddedMatcher(t *testing.T) {
	const writers = 32

	storage := New()
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			storage.AddOperator(&Item{
				TemplateID: fmt.Sprintf("global-%d", i),
				Operators:  []*operators.Operators{{TemplateID: fmt.Sprintf("global-%d", i)}},
			})
			_ = storage.HasMatchers()
			_ = storage.Reads("body")
			_ = storage.NeedsResponse()
			// the scan path walks the list too, and it runs while the loader is
			// still adding: this is the read the lock is there for
			storage.Match(output.InternalEvent{}, nil, nil, false, func(output.InternalEvent, *operators.Result) {})
		}(i)
	}
	wg.Wait()

	require.Len(t, storage.items(), writers, "every concurrently added global matcher must be kept")
}

// TestStorageMatchesWhileMatchersAreAdded guards the read the scan path makes:
// Match walks the list of matchers while the loader is still adding to it, so a
// read that took the list without the lock would race with an append.
func TestStorageMatchesWhileMatchersAreAdded(t *testing.T) {
	storage := New()
	// an item with no operators is enough: the walk of the list is what races
	storage.AddOperator(&Item{TemplateID: "seed"})

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				storage.Match(output.InternalEvent{}, nil, nil, false, func(output.InternalEvent, *operators.Result) {})
			}
		}
	}()

	// the adds are spread out so the matcher runs while the list is appended to,
	// which is the overlap the lock is there for
	const writers = 200
	for i := 0; i < writers; i++ {
		storage.AddOperator(&Item{TemplateID: fmt.Sprintf("global-%d", i)})
		time.Sleep(10 * time.Microsecond)
	}
	close(stop)
	wg.Wait()

	require.Len(t, storage.items(), writers+1)
}

package utils

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

// BlockValues carries the values the blocks of a template produced from one
// block to the next, under the id of the block that produced them, and
// serializes the result callback that records them.
//
// A block that sends in parallel (payload threads, race) calls the result
// callback from several goroutines, so the callback of one block has to run one
// result at a time: the values it records and the events it logs are shared.
// Every engine shares values this way; the flow engine used to pass an empty
// previous event, so a flow template never saw them.
type BlockValues struct {
	mu       sync.Mutex
	previous *mapsutil.SyncLockMap[string, any]
}

// NewBlockValues returns an empty set of block values.
func NewBlockValues() *BlockValues {
	return &BlockValues{previous: mapsutil.NewSyncLockMap[string, any]()}
}

// Previous returns the values of the blocks that ran so far, for the previous
// event of the next block.
func (b *BlockValues) Previous() output.InternalEvent {
	return output.InternalEvent(b.previous.GetAll())
}

// Callback wraps the result callback of a block: it records the values the
// block produced under its id, then hands the event to onEvent, one result at
// a time. The id is read from the request inside the callback, so a block that
// emits no event never asks for it.
func (b *BlockValues) Callback(req protocols.Request, onEvent func(*output.InternalWrappedEvent)) func(*output.InternalWrappedEvent) {
	return func(event *output.InternalWrappedEvent) {
		if event == nil {
			// ideally this should never happen since the protocol exits on error
			// and does not call the callback
			return
		}

		b.mu.Lock()
		defer b.mu.Unlock()

		FillPreviousEvent(req.GetID(), event, b.previous)
		onEvent(event)
	}
}

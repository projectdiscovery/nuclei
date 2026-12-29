package interactsh

import (
	"strconv"
	"testing"
	"time"

	interactshTypes "github.com/projectdiscovery/interactsh/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

func TestEvictionFromSeconds(t *testing.T) {
	t.Parallel()
	require.Equal(t, time.Duration(0), EvictionFromSeconds(0))
	require.Equal(t, time.Duration(0), EvictionFromSeconds(-1))
	require.Equal(t, 300*time.Second, EvictionFromSeconds(300))
	require.Equal(t, time.Duration(MaxEvictionSeconds)*time.Second, EvictionFromSeconds(int(MaxEvictionSeconds)))
	if strconv.IntSize == 64 {
		require.Positive(t, EvictionFromSeconds(int(MaxEvictionSeconds)+1))
	}
}

func TestClientEvictionForUsesRequestOverride(t *testing.T) {
	t.Parallel()

	client, err := New(&Options{Eviction: 60 * time.Second, CacheSize: 10})
	require.NoError(t, err)

	require.Equal(t, 60*time.Second, client.evictionFor(nil))
	require.Equal(t, 60*time.Second, client.evictionFor(&RequestData{}))
	require.Equal(t, 300*time.Second, client.evictionFor(&RequestData{Eviction: 300 * time.Second}))
}

func TestRequestEventStoresWithPerRequestEviction(t *testing.T) {
	t.Parallel()

	client, err := New(&Options{Eviction: 60 * time.Second, CacheSize: 10})
	require.NoError(t, err)
	client.hostname = "oast.example"

	id := "abc123"
	url := id + "." + client.hostname
	data := &RequestData{
		Event: &output.InternalWrappedEvent{InternalEvent: map[string]interface{}{
			templateIdAttribute: "test-template",
			"host":              "example.com",
		}},
		Eviction: 50 * time.Millisecond,
	}

	client.RequestEvent([]string{url}, data)

	got, err := client.requests.Get(id)
	require.NoError(t, err)
	require.Equal(t, data, got)

	require.Eventually(t, func() bool {
		_, err := client.requests.Get(id)
		return err != nil
	}, time.Second, 10*time.Millisecond)
}

func TestCloseSkipsDefaultEvictionWait(t *testing.T) {
	t.Parallel()

	options := DefaultOptions(nil, nil, nil)
	options.CooldownPeriod = 0
	options.Eviction = 5 * time.Second
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.example")

	scope := client.NewRequestScope()
	client.RequestEvent([]string{"scoped.oast.example"}, &RequestData{
		Event: &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{}},
		Scope: scope,
	})
	client.RequestEvent([]string{"default.oast.example"}, &RequestData{
		Event: &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{}},
	})

	start := time.Now()
	scope.Close()
	require.Less(t, time.Since(start), 2*time.Second)

	start = time.Now()
	client.Close()
	require.Less(t, time.Since(start), 2*time.Second)
}

func TestClientCloseWaitsForPendingEvictionDeadline(t *testing.T) {
	t.Parallel()

	options := DefaultOptions(nil, nil, nil)
	options.CooldownPeriod = 0
	options.Eviction = 60 * time.Second
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.example")

	client.RequestEvent([]string{"pending.oast.example"}, &RequestData{
		Event:    &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{}},
		Eviction: 75 * time.Millisecond,
	})

	start := time.Now()
	client.Close()
	elapsed := time.Since(start)
	require.GreaterOrEqual(t, elapsed, 50*time.Millisecond)
	require.Less(t, elapsed, 2*time.Second)
}

func TestRequestScopeCloseWaitsForItsEvictionDeadline(t *testing.T) {
	t.Parallel()

	options := DefaultOptions(nil, nil, nil)
	options.CooldownPeriod = 0
	options.Eviction = 60 * time.Second
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.example")

	closing := client.NewRequestScope()
	other := client.NewRequestScope()
	client.RequestEvent([]string{"closing.oast.example"}, &RequestData{
		Event:    &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{}},
		Scope:    closing,
		Eviction: 75 * time.Millisecond,
	})
	client.RequestEvent([]string{"other.oast.example"}, &RequestData{
		Event:    &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{}},
		Scope:    other,
		Eviction: 60 * time.Second,
	})

	start := time.Now()
	closing.Close()
	elapsed := time.Since(start)
	require.GreaterOrEqual(t, elapsed, 50*time.Millisecond)
	require.Less(t, elapsed, 2*time.Second)
	require.True(t, client.requests.Has("other"), "closing one scope must wait only for its own registrations")
}

func TestRequestScopeCloseSkipsRemovedRegistrations(t *testing.T) {
	t.Parallel()

	options := DefaultOptions(nil, nil, nil)
	options.CooldownPeriod = 0
	options.Eviction = 60 * time.Second
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.example")

	scope := client.NewRequestScope()
	client.RequestEvent([]string{"matched.oast.example"}, &RequestData{
		Event: &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{}},
		Scope: scope,
	})
	client.requests.Remove("matched")

	start := time.Now()
	scope.Close()
	require.Less(t, time.Since(start), time.Second)
}

func TestRequestEventWithBufferedInteractionUsesPerRequestEviction(t *testing.T) {
	t.Parallel()

	client, err := New(&Options{Eviction: 50 * time.Millisecond, CacheSize: 10})
	require.NoError(t, err)
	client.hostname = "oast.example"
	client.initializeCaches()

	id := "buffered123"
	client.bufferInteraction(&interactshTypes.Interaction{UniqueID: id, FullId: id, Protocol: "dns"})

	data := &RequestData{
		Event: &output.InternalWrappedEvent{InternalEvent: map[string]interface{}{
			templateIdAttribute: "test-template",
			"host":              "example.com",
		}},
		Eviction: 5 * time.Second,
	}
	client.RequestEvent([]string{id + "." + client.hostname}, data)

	time.Sleep(300 * time.Millisecond)
	got, err := client.requests.Get(id)
	require.NoError(t, err)
	require.Equal(t, data, got)
}

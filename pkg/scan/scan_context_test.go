package scan

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

func TestLogErrorEventWithoutInternalEvent(t *testing.T) {
	sc := NewScanContext(context.Background(), nil)
	sc.withEvents = true
	withMap := &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{}}
	withoutMap := &output.InternalWrappedEvent{}
	sc.LogEvent(withoutMap)
	sc.LogEvent(withMap)

	require.NotPanics(t, func() { sc.LogError(errors.New("boom")) })
	require.Equal(t, "boom", withMap.InternalEvent["error"])
	require.Nil(t, withoutMap.InternalEvent)
}

func TestLogWarningEventWithoutInternalEvent(t *testing.T) {
	sc := NewScanContext(context.Background(), nil)
	sc.withEvents = true
	withoutMap := &output.InternalWrappedEvent{}
	sc.LogEvent(withoutMap)

	require.NotPanics(t, func() { sc.LogWarning("careful %d", 1) })
}

func TestGenerateResultReturnsSnapshot(t *testing.T) {
	sc := NewScanContext(context.Background(), nil)
	sc.LogEvent(&output.InternalWrappedEvent{Results: []*output.ResultEvent{{TemplateID: "a"}}})

	got := sc.GenerateResult()
	require.Len(t, got, 1)
	got[0] = nil

	again := sc.GenerateResult()
	require.Len(t, again, 1)
	require.NotNil(t, again[0])
	require.Equal(t, "a", again[0].TemplateID)
}

func TestGenerateErrorMessageConcurrentWithLogError(t *testing.T) {
	sc := NewScanContext(context.Background(), nil)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			sc.LogError(errors.New("boom"))
		}()
		go func() {
			defer wg.Done()
			_ = sc.GenerateErrorMessage()
		}()
	}
	wg.Wait()
	require.Error(t, sc.GenerateErrorMessage())
}

// A callback is part of the context's public surface. A callback that logs to
// the context it belongs to must not deadlock, so the context must not hold
// its lock while it calls out.
func TestCallbackMayLogToItsOwnContext(t *testing.T) {
	sc := NewScanContext(context.Background(), nil)
	sc.OnResult = func(*output.InternalWrappedEvent) {
		sc.LogWarning("callback ran")
	}
	sc.OnError = func(error) {
		sc.LogWarning("callback ran")
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		sc.LogEvent(&output.InternalWrappedEvent{Results: []*output.ResultEvent{{TemplateID: "a"}}})
		sc.LogError(errors.New("boom"))
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a callback that logs to its own context deadlocked")
	}
}

// GenerateResult hands results to the caller. The context keeps logging errors
// after that, and it must not write into the results the caller now holds.
func TestGenerateResultIsNotMutatedAfterReturn(t *testing.T) {
	sc := NewScanContext(context.Background(), nil)
	sc.LogEvent(&output.InternalWrappedEvent{Results: []*output.ResultEvent{{TemplateID: "a"}}})
	results := sc.GenerateResult()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			_ = results[0].Error
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			sc.LogError(errors.New("boom"))
		}
	}()
	wg.Wait()
}

func TestEventMessageIsNotStaleUnderConcurrentLogError(t *testing.T) {
	sc := NewScanContext(context.Background(), nil)
	sc.withEvents = true
	event := &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{}}
	sc.LogEvent(event)

	// The message written into the event is computed under the context lock and
	// written after it is released. With several callers, one that computed an
	// older message must not write it after a newer one, or the event reports
	// less than the context knows.
	for i := 0; i < 200; i++ {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for j := 0; j < 12; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				sc.LogError(errors.New("boom"))
			}()
		}
		close(start)
		wg.Wait()

		want := sc.GenerateErrorMessage()
		require.NotNil(t, want)
		event.RLock()
		got := event.InternalEvent["error"]
		event.RUnlock()
		require.Equal(t, want.Error(), got, "iteration %d", i)
	}
}

func TestEventWarningIsNotStaleUnderConcurrentLogWarning(t *testing.T) {
	sc := NewScanContext(context.Background(), nil)
	sc.withEvents = true
	event := &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{}}
	sc.LogEvent(event)

	for i := 0; i < 200; i++ {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for j := 0; j < 12; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				sc.LogWarning("careful %d", 1)
			}()
		}
		close(start)
		wg.Wait()

		sc.m.Lock()
		want := strings.Join(sc.warnings, "; ")
		sc.m.Unlock()
		event.RLock()
		got := event.InternalEvent["warning"]
		event.RUnlock()
		require.Equal(t, want, got, "iteration %d", i)
	}
}

// Concurrent requests of one template log on the same context, and the context
// mutex used to be held around the hooks, so a callback never ran twice at
// once. The callbacks in the tree rely on that and write shared state without a
// lock of their own: the workflow's firstMatched and lazy's extracts map. A
// second callback running at the same time is a data race there and a
// concurrent map write, so the hooks have to stay serialized per kind.
func TestOnResultCallbacksRunOneAtATime(t *testing.T) {
	sc := NewScanContext(context.Background(), nil)

	var firstMatched bool
	extracts := map[string]string{}

	sc.OnResult = func(e *output.InternalWrappedEvent) {
		if len(e.Results) > 0 {
			firstMatched = true
		}
		if e.OperatorsResult != nil {
			for k, values := range e.OperatorsResult.Extracts {
				if len(values) > 0 {
					extracts[k] = values[0]
				}
			}
		}
		// keep the callback in flight long enough for a second one to overlap it
		time.Sleep(2 * time.Millisecond)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sc.LogEvent(&output.InternalWrappedEvent{
				Results: []*output.ResultEvent{{TemplateID: "a"}},
				OperatorsResult: &operators.Result{
					Extracts: map[string][]string{"extract": {strconv.Itoa(i)}},
				},
			})
		}(i)
	}
	wg.Wait()

	require.True(t, firstMatched)
	require.Len(t, extracts, 1)
	require.Contains(t, extracts, "extract")
}

// A hook that panics must not leave its callback mutex held: the caller can
// recover the panic, and the next callback of that kind still has to run.
func TestCallbackPanicDoesNotBlockTheNextCallback(t *testing.T) {
	run := func(t *testing.T, log func(*ScanContext), setHook func(*ScanContext, func())) {
		t.Helper()

		sc := NewScanContext(context.Background(), nil)
		calls := 0
		setHook(sc, func() {
			calls++
			if calls == 1 {
				panic("hook exploded")
			}
		})

		func() {
			defer func() {
				require.NotNil(t, recover(), "the hook was expected to panic")
			}()
			log(sc)
		}()

		done := make(chan struct{})
		go func() {
			defer close(done)
			log(sc)
		}()

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the second callback of the same kind never ran")
		}
		require.Equal(t, 2, calls)
	}

	event := &output.InternalWrappedEvent{Results: []*output.ResultEvent{{TemplateID: "a"}}}

	t.Run("result", func(t *testing.T) {
		run(t, func(sc *ScanContext) { sc.LogEvent(event) },
			func(sc *ScanContext, hook func()) {
				sc.OnResult = func(*output.InternalWrappedEvent) { hook() }
			})
	})
	t.Run("error", func(t *testing.T) {
		run(t, func(sc *ScanContext) { sc.LogError(errors.New("boom")) },
			func(sc *ScanContext, hook func()) {
				sc.OnError = func(error) { hook() }
			})
	})
	t.Run("warning", func(t *testing.T) {
		run(t, func(sc *ScanContext) { sc.LogWarning("careful") },
			func(sc *ScanContext, hook func()) {
				sc.OnWarning = func(string) { hook() }
			})
	})
}

// LogEvent hands the hook the same result pointers it stores, and LogError
// writes the scan error into the recorded results. A hook that reads a result
// while another goroutine logs an error is reading it while it is written.
func TestHookReadingResultsDoesNotRaceLogError(t *testing.T) {
	sc := NewScanContext(context.Background(), nil)

	started := make(chan struct{})
	writerDone := make(chan struct{})
	sc.OnResult = func(e *output.InternalWrappedEvent) {
		close(started)
		for {
			select {
			case <-writerDone:
				return
			default:
				_, _ = json.Marshal(e.Results)
			}
		}
	}

	go func() {
		<-started
		sc.LogError(errors.New("boom"))
		close(writerDone)
	}()

	sc.LogEvent(&output.InternalWrappedEvent{Results: []*output.ResultEvent{{TemplateID: "a", Host: "https://test.com"}}})
}

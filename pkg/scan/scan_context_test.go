package scan

import (
	"context"
	"errors"
	"sync"
	"testing"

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

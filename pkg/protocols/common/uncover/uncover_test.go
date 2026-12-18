package uncover

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/uncover"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
	"github.com/projectdiscovery/goleak"
)

// endlessSource stands in for an uncover agent that keeps returning hits
// until its context is cancelled.
func endlessSource(ctx context.Context) <-chan sources.Result {
	out := make(chan sources.Result)
	go func() {
		defer close(out)
		for i := 0; ; i++ {
			select {
			case <-ctx.Done():
				return
			case out <- sources.Result{Host: "example.com", Port: 80, IP: "1.1.1.1"}:
			}
		}
	}()
	return out
}

func TestStreamUncoverResultsStopsOnContextCancel(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx, cancel := context.WithCancel(context.Background())
	out := streamUncoverResults(ctx, endlessSource(ctx), "ip:port")

	require.Equal(t, "1.1.1.1:80", <-out)
	// the consumer walks away without draining out
	cancel()
	time.Sleep(50 * time.Millisecond)
}

func TestGetUncoverTargetsFromMetadataLimitStopsProducers(t *testing.T) {
	defer goleak.VerifyNone(t)

	orig := getTargetsFromUncover
	defer func() { getTargetsFromUncover = orig }()
	getTargetsFromUncover = func(ctx context.Context, outputFormat string, _ *uncover.Options) (chan string, error) {
		return streamUncoverResults(ctx, endlessSource(ctx), outputFormat), nil
	}

	tpl := &templates.Template{Info: model.Info{Metadata: map[string]interface{}{"shodan-query": "title:test"}}}
	ch := GetUncoverTargetsFromMetadata(context.Background(), []*templates.Template{tpl}, "ip:port", &uncover.Options{Limit: 3})

	var got []string
	for host := range ch {
		got = append(got, host)
	}
	require.Len(t, got, 3)
	time.Sleep(50 * time.Millisecond)
}

func TestGetUncoverTargetsFromMetadataCancelWithoutReader(t *testing.T) {
	defer goleak.VerifyNone(t)

	orig := getTargetsFromUncover
	defer func() { getTargetsFromUncover = orig }()
	getTargetsFromUncover = func(ctx context.Context, outputFormat string, _ *uncover.Options) (chan string, error) {
		return streamUncoverResults(ctx, endlessSource(ctx), outputFormat), nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	tpl := &templates.Template{Info: model.Info{Metadata: map[string]interface{}{"shodan-query": "title:test"}}}
	ch := GetUncoverTargetsFromMetadata(ctx, []*templates.Template{tpl}, "ip:port", &uncover.Options{})

	<-ch
	cancel()
	time.Sleep(50 * time.Millisecond)
}

func TestGetUncoverTargetsFromMetadataOneEngineFailingKeepsOthers(t *testing.T) {
	defer goleak.VerifyNone(t)

	orig := getTargetsFromUncover
	defer func() { getTargetsFromUncover = orig }()
	getTargetsFromUncover = func(ctx context.Context, outputFormat string, opts *uncover.Options) (chan string, error) {
		if len(opts.Agents) == 1 && opts.Agents[0] == "shodan" {
			return nil, errors.New("invalid api key")
		}
		src := make(chan sources.Result, 1)
		src <- sources.Result{Host: "ok.example.com", Port: 443}
		close(src)
		return streamUncoverResults(ctx, src, outputFormat), nil
	}

	tpl := &templates.Template{Info: model.Info{Metadata: map[string]interface{}{
		"shodan-query": "title:a",
		"fofa-query":   "title=\"a\"",
	}}}
	ch := GetUncoverTargetsFromMetadata(context.Background(), []*templates.Template{tpl}, "host:port", &uncover.Options{})

	var got []string
	for host := range ch {
		got = append(got, host)
	}
	require.Equal(t, []string{"ok.example.com"}, got)
}

func TestStreamUncoverResultsSkipsErrorsAndFormats(t *testing.T) {
	defer goleak.VerifyNone(t)

	src := make(chan sources.Result, 3)
	src <- sources.Result{Error: errors.New("rate limited")}
	src <- sources.Result{Host: "a.example.com", Port: 8080, IP: "10.0.0.1"}
	src <- sources.Result{Host: "b.example.com"} // no ip/port: falls back to host
	close(src)

	var got []string
	for v := range streamUncoverResults(context.Background(), src, "ip:port") {
		got = append(got, v)
	}
	require.Equal(t, []string{"10.0.0.1:8080", "b.example.com"}, got)
}

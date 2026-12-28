package http

import (
	"context"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/stretchr/testify/require"
)

type fuzzLogRecord struct {
	message string
	level   levels.Level
}

type fuzzLogRecorder struct{ records []fuzzLogRecord }

func (w *fuzzLogRecorder) Write(data []byte, level levels.Level) {
	w.records = append(w.records, fuzzLogRecord{message: string(data), level: level})
}

// A fuzzing rule whose part the target's request does not hold sends nothing,
// and the run used to report that as "No results found" like any other scan: a
// DAST template that could not apply to the target looked like a clean scan of
// it. The template now says so once, at the default verbosity, naming the
// target; further targets of the same template stay verbose.
func TestFuzzingRuleThatMatchesNothingIsReportedOnce(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.DAST = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, nil)
	t.Cleanup(executorOptions.RateLimiter.Stop)

	request := &Request{
		Fuzzing: []*fuzz.Rule{
			{Part: "query", Type: "replace", Mode: "single", Keys: []string{"absent"}, Fuzz: fuzz.SliceOrMapSlice{Value: []string{"payload"}}},
		},
	}
	require.NoError(t, request.Compile(executorOptions))

	recorder := &fuzzLogRecorder{}
	previous := gologger.DefaultLogger
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(true))
	logger.SetWriter(recorder)
	logger.SetMaxLevel(levels.LevelInfo)
	gologger.DefaultLogger = logger
	t.Cleanup(func() { gologger.DefaultLogger = previous })

	targets := []string{"http://127.0.0.1:1/one?q=seed", "http://127.0.0.1:1/two?q=seed"}
	for _, target := range targets {
		input := contextargs.NewWithInput(context.Background(), target)
		err := request.executeFuzzingRule(input, nil, func(*output.InternalWrappedEvent) {})
		require.NoError(t, err, "a target the template cannot fuzz is not a scan failure")
	}

	reported := 0
	for _, record := range recorder.records {
		if strings.Contains(record.message, "no fuzzing rule matched") {
			reported++
			require.Contains(t, record.message, targets[0], "the line names the target it could not fuzz")
		}
	}
	require.Equal(t, 1, reported, "the template says it sent nothing once, not once per target")
}

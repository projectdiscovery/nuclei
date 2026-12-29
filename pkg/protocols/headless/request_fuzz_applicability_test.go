package headless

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

type headlessLogRecord struct {
	message string
	level   levels.Level
}

type headlessLogRecorder struct{ records []headlessLogRecord }

func (w *headlessLogRecorder) Write(data []byte, level levels.Level) {
	w.records = append(w.records, headlessLogRecord{message: string(data), level: level})
}

func (w *headlessLogRecorder) reportedNoMatch() []headlessLogRecord {
	var lines []headlessLogRecord
	for _, record := range w.records {
		if strings.Contains(record.message, "no fuzzing rule matched") {
			lines = append(lines, record)
		}
	}
	return lines
}

// A fuzzing rule whose part the target's request does not hold sends nothing.
// The headless path used to wrap that as "could not execute rule" and return it,
// so a target the template cannot fuzz was reported as a failed execution. The
// rule is classified as not applicable instead, and the template says once that
// it sent nothing, through the execution's logger.
func TestHeadlessFuzzingRuleThatMatchesNothingIsNotAnExecutionFailure(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.DAST = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, nil)
	t.Cleanup(executorOptions.RateLimiter.Stop)

	recorder := &headlessLogRecorder{}
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(true))
	logger.SetWriter(recorder)
	logger.SetMaxLevel(levels.LevelInfo)
	executorOptions.Logger = logger

	request := &Request{
		Fuzzing: []*fuzz.Rule{
			{Part: "query", Type: "replace", Mode: "single", Keys: []string{"absent"}, Fuzz: fuzz.SliceOrMapSlice{Value: []string{"payload"}}},
		},
	}
	require.NoError(t, request.Compile(executorOptions))

	for _, target := range []string{"http://127.0.0.1:1/one?q=seed", "http://127.0.0.1:1/two?q=seed"} {
		input := contextargs.NewWithInput(context.Background(), target)
		err := request.executeFuzzingRule(input, nil, nil, func(*output.InternalWrappedEvent) {})
		require.NoError(t, err, "a target the template cannot fuzz is not a failed execution")
	}

	lines := recorder.reportedNoMatch()
	require.Len(t, lines, 1, "the template says it sent nothing once, not once per target")
	require.Contains(t, lines[0].message, "http://127.0.0.1:1/one?q=seed")
	require.Equal(t, levels.LevelInfo, lines[0].level, "shown by default, dropped under -silent")
}

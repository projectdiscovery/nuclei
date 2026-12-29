package http

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	inputtypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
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

func (w *fuzzLogRecorder) reportedNoMatch() []fuzzLogRecord {
	var lines []fuzzLogRecord
	for _, record := range w.records {
		if strings.Contains(record.message, "no fuzzing rule matched") || strings.Contains(record.message, "fuzz pre-condition did not match") {
			lines = append(lines, record)
		}
	}
	return lines
}

// newUnmatchedFuzzRequest compiles a request whose only fuzzing rule names a
// query key the targets do not carry, so the rule cannot apply to any of them.
func newUnmatchedFuzzRequest(t *testing.T, recorder *fuzzLogRecorder) (*Request, *protocols.ExecutorOptions) {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.DAST = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, nil)
	t.Cleanup(executorOptions.RateLimiter.Stop)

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
	return request, executorOptions
}

// A fuzzing rule whose part the target's request does not hold sends nothing,
// and the run used to report that as "No results found" like any other scan: a
// DAST template that could not apply to the target looked like a clean scan of
// it. The template now says so once, through the execution's logger, naming the
// target; further targets of the same template stay verbose.
func TestFuzzingRuleThatMatchesNothingIsReportedOnce(t *testing.T) {
	recorder := &fuzzLogRecorder{}
	request, _ := newUnmatchedFuzzRequest(t, recorder)
	// the compile paths hand every block of a template one report; a request
	// built directly keeps its own and may say it once per target
	request.SetFuzzNoMatchReport(&FuzzNoMatchReport{})

	for _, target := range []string{"http://127.0.0.1:1/one?q=seed", "http://127.0.0.1:1/two?q=seed"} {
		input := contextargs.NewWithInput(context.Background(), target)
		require.NoError(t, request.executeFuzzingRule(input, nil, func(*output.InternalWrappedEvent) {}),
			"a target the template cannot fuzz is not a scan failure")
	}

	lines := recorder.reportedNoMatch()
	require.Len(t, lines, 1, "the template says it sent nothing once, not once per target")
	require.Contains(t, lines[0].message, "http://127.0.0.1:1/one?q=seed", "the line names the target it could not fuzz")
	require.Equal(t, levels.LevelInfo, lines[0].level, "the line shows at the default verbosity and drops under -silent")

	for _, record := range recorder.records {
		require.NotContains(t, record.message, "the rules could not run for",
			"a rule set that matched nothing is not a failed execution")
	}
}

// Every HTTP block of one template shares the report, so two blocks that both
// match nothing say it once between them rather than once each.
func TestFuzzingNoMatchIsReportedOncePerTemplate(t *testing.T) {
	recorder := &fuzzLogRecorder{}
	first, _ := newUnmatchedFuzzRequest(t, recorder)

	shared := &FuzzNoMatchReport{}
	first.SetFuzzNoMatchReport(shared)
	second := *first
	second.SetFuzzNoMatchReport(shared)

	for _, request := range []*Request{first, &second} {
		input := contextargs.NewWithInput(context.Background(), "http://127.0.0.1:1/one?q=seed")
		require.NoError(t, request.executeFuzzingRule(input, nil, func(*output.InternalWrappedEvent) {}))
	}

	require.Len(t, recorder.reportedNoMatch(), 1, "one line for the template, not one per HTTP block")
}

// A target that came from a raw-request file has its input replaced with the
// serialized request before the rules run, so the diagnostic has to name the URL
// instead: the line used to carry the whole request.
func TestFuzzingNoMatchNamesTheURLForARawRequestInput(t *testing.T) {
	recorder := &fuzzLogRecorder{}
	request, _ := newUnmatchedFuzzRequest(t, recorder)
	request.SetFuzzNoMatchReport(&FuzzNoMatchReport{})

	const target = "http://127.0.0.1:1/one"
	raw := "GET /one HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"
	captured, err := inputtypes.ParseRawRequestWithURL(raw, target)
	require.NoError(t, err)

	input := contextargs.NewWithInput(context.Background(), target)
	input.MetaInput.ReqResp = captured
	require.NoError(t, request.executeFuzzingRule(input, nil, func(*output.InternalWrappedEvent) {}))

	lines := recorder.reportedNoMatch()
	require.Len(t, lines, 1)
	require.Contains(t, lines[0].message, target, "the line names the target URL")
	require.NotContains(t, lines[0].message, "HTTP/1.1", "the line must not carry the serialized request")
}

// A fuzz pre-condition that does not match sends nothing either, and that was as
// silent as a rule that matches no part: the template says it once, with the
// reason, so the two cases are told apart.
func TestFuzzingPreConditionThatMatchesNothingIsReportedOnce(t *testing.T) {
	recorder := &fuzzLogRecorder{}
	request, executorOptions := newUnmatchedFuzzRequest(t, recorder)
	request.SetFuzzNoMatchReport(&FuzzNoMatchReport{})
	request.FuzzPreCondition = []*matchers.Matcher{{
		Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
		DSL:  []string{"status_code == 999"},
	}}
	require.NoError(t, request.Compile(executorOptions))

	for _, target := range []string{"http://127.0.0.1:1/one?q=seed", "http://127.0.0.1:1/two?q=seed"} {
		input := contextargs.NewWithInput(context.Background(), target)
		require.NoError(t, request.executeFuzzingRule(input, nil, func(*output.InternalWrappedEvent) {}))
	}

	lines := recorder.reportedNoMatch()
	require.Len(t, lines, 1, "the template says it once, not once per target")
	require.Contains(t, lines[0].message, "the fuzz pre-condition did not match")
	require.Contains(t, lines[0].message, "http://127.0.0.1:1/one?q=seed")
}

// A rule that could not run was logged only with -v, so a DAST template failing
// on every target read as one that found nothing. The failure is reported once
// per template, with the reason, through the execution's logger.
func TestFuzzingFailureIsReportedOncePerTemplate(t *testing.T) {
	recorder := &fuzzLogRecorder{}
	request, _ := newUnmatchedFuzzRequest(t, recorder)
	request.SetFuzzNoMatchReport(&FuzzNoMatchReport{})

	for _, target := range []string{"http://127.0.0.1:1/one?q=seed", "http://127.0.0.1:1/two?q=seed"} {
		request.reportFuzzFailure(target, errors.New("could not render the payload"))
	}

	var lines []fuzzLogRecord
	for _, record := range recorder.records {
		if strings.Contains(record.message, "the rules could not run for") {
			lines = append(lines, record)
		}
	}
	require.Len(t, lines, 1, "one line per template, not one per target")
	require.Contains(t, lines[0].message, "http://127.0.0.1:1/one?q=seed")
	require.Contains(t, lines[0].message, "could not render the payload")
	require.Equal(t, levels.LevelInfo, lines[0].level)
}

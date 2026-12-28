package fuzz

import (
	"context"
	"net/http"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestExperimentRuleWithNoMatchingPart(t *testing.T) {
	for _, target := range []string{
		"http://127.0.0.1/echo",
		"http://127.0.0.1/echo?p=seed",
	} {
		rule := &Rule{
			Part: component.RequestQueryComponent,
			Type: "replace",
			Mode: "single",
			Fuzz: SliceOrMapSlice{Value: []string{"payload"}},
		}
		require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
			Variables: newFuzzTestVariables(),
			Options:   &types.Options{},
		}))
		req, err := retryablehttp.NewRequest(http.MethodGet, target, nil)
		require.NoError(t, err)
		sent := 0
		err = rule.Execute(&ExecuteRuleInput{
			Input:       contextargs.NewWithInput(context.Background(), target),
			BaseRequest: req,
			Callback:    func(GeneratedRequest) bool { sent++; return true },
		})
		t.Logf("target=%s err=%v requests=%d", target, err, sent)
	}
}

package headless

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func TestRequestsIncludesPayloadExecutions(t *testing.T) {
	payloads := map[string]interface{}{
		"username": []string{"admin", "root"},
		"password": []string{"password", "toor", "guest"},
	}
	generator, err := generators.New(payloads, generators.ClusterBombAttack, "", nil, "", types.DefaultOptions())
	require.NoError(t, err)

	request := &Request{
		AttackType: generators.AttackTypeHolder{Value: generators.ClusterBombAttack},
		Payloads:   payloads,
		generator:  generator,
	}
	require.Equal(t, 6, request.Requests())
}

// DynamicValues carries URL variables generated from the original input, and
// the engine merges payloads over the variables generated from the fuzzed
// input. Without regeneration, {{BaseURL}} in a navigate step renders as the
// original URL and a part: path payload never reaches the page (#8690).
func TestValuesForFuzzedRequestUsesFuzzedURL(t *testing.T) {
	original := contextargs.NewWithInput(context.Background(), "http://127.0.0.1:18765/one/two/three?q=1")
	dynamicValues := protocolutils.GenerateVariablesWithContextArgs(original, false)
	dynamicValues["marker"] = "FUZZED"

	fuzzed := original.Clone()
	fuzzed.MetaInput.Input = "http://127.0.0.1:18765/one/twoFUZZED/three?q=1"

	values := valuesForFuzzedRequest(dynamicValues, fuzzed)
	require.Equal(t, "http://127.0.0.1:18765/one/twoFUZZED/three", values["BaseURL"])
	require.Equal(t, "/one/twoFUZZED", values["Path"])
	require.Equal(t, "FUZZED", values["marker"], "non-URL values are preserved")
	require.Equal(t, "http://127.0.0.1:18765/one/two/three", dynamicValues["BaseURL"], "input map is not mutated")
}

// Query fuzzing updates Query; header/cookie fuzzing leaves the URL (and so
// the regenerated URL variables) unchanged.
func TestValuesForFuzzedRequestQueryAndUnchangedURL(t *testing.T) {
	original := contextargs.NewWithInput(context.Background(), "http://127.0.0.1:18765/one/two/three?q=1")
	dynamicValues := protocolutils.GenerateVariablesWithContextArgs(original, false)
	dynamicValues["marker"] = "FUZZED"

	queryFuzzed := original.Clone()
	queryFuzzed.MetaInput.Input = "http://127.0.0.1:18765/one/two/three?q=1FUZZED"
	values := valuesForFuzzedRequest(dynamicValues, queryFuzzed)
	require.Equal(t, "?q=1FUZZED", values["Query"])
	require.Equal(t, "http://127.0.0.1:18765/one/two/three", values["BaseURL"])

	headerFuzzed := original.Clone() // header/cookie fuzzing does not change the URL
	values = valuesForFuzzedRequest(dynamicValues, headerFuzzed)
	require.Equal(t, dynamicValues["BaseURL"], values["BaseURL"])
	require.Equal(t, dynamicValues["Path"], values["Path"])
	require.Equal(t, "FUZZED", values["marker"])
}

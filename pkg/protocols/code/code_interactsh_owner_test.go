package code

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// keepingInteractsh keeps the registrations and does nothing else.
type keepingInteractsh struct {
	interactsh.IClient

	requests []*interactsh.RequestData
}

func (k *keepingInteractsh) RequestEvent(_ []string, data *interactsh.RequestData) {
	k.requests = append(k.requests, data)
}

// The registration of a run past its deadline names its input and the resume
// entry that owns it, so a late result that cannot be written reopens the
// target instead of leaving it counted as done.
func TestRegisterInteractshWithoutResponseCarriesInputAndOwner(t *testing.T) {
	keeper := &keepingInteractsh{}
	request := &Request{options: &protocols.ExecutorOptions{Options: &types.Options{}, Interactsh: keeper}}
	input := contextargs.NewWithInput(context.Background(), "https://example.com")
	owner := &contextargs.InteractionOwner{ResumeKey: "oob.yaml", Index: 3}
	input.InteractionOwner = owner

	request.registerInteractshWithoutResponse(input, output.InternalEvent{}, []string{"abc.oast.fun"})

	require.Len(t, keeper.requests, 1)
	require.Equal(t, "https://example.com", keeper.requests[0].Input)
	require.Same(t, owner, keeper.requests[0].Owner)
}

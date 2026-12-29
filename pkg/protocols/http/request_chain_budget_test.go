package http

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// A request that carries an @timeout keeps it as its chain budget. The client
// clock the chain replaced was the -timeout one, and the annotation used to
// raise it to its own value, so a shorter -timeout never cut an annotation down.
func TestChainBudgetKeepsAnAnnotationLongerThanTimeout(t *testing.T) {
	request := &Request{options: &protocols.ExecutorOptions{Options: &types.Options{Timeout: 5}}}

	require.Equal(t, 10*time.Second, request.chainBudget(10*time.Second, ErrTimeoutAnnotationDeadline),
		"an @timeout of 10s stays 10s under -timeout 5")
	require.Equal(t, 2*time.Second, request.chainBudget(2*time.Second, ErrTimeoutAnnotationDeadline),
		"a shorter @timeout is its own budget")
	require.Equal(t, 5*time.Second, request.chainBudget(0, nil),
		"a request without a deadline of its own gets the client's clock")
	require.Equal(t, 3*time.Second, request.chainBudget(3*time.Second, nil),
		"a budget shorter than the client clock is kept")
}

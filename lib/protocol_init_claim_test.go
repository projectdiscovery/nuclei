package nuclei

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestClaimProtocolInitHandsOneOwner pins the claim: one constructor runs the
// initialization of an execution id, and the ones that arrive while it runs wait
// for its outcome instead of starting a second one.
func TestClaimProtocolInitHandsOneOwner(t *testing.T) {
	const id = "claim-test-one-owner"

	claim, owner := claimProtocolInit(id)
	require.True(t, owner, "the first caller owns the initialization")

	second, secondOwner := claimProtocolInit(id)
	require.False(t, secondOwner)
	require.Same(t, claim, second)

	select {
	case <-second.done:
		t.Fatal("a waiting constructor must not see the claim finished before it is")
	default:
	}

	finishProtocolInit(id, claim, nil)
	<-second.done
	require.NoError(t, second.err)
}

// TestClaimingOneIdDoesNotBlockAnother pins what the global lock cost: while the
// initialization of one execution id runs, a constructor of another id claims
// its own and finishes, because the claim is per id and the lock covers only the
// map.
func TestClaimingOneIdDoesNotBlockAnother(t *testing.T) {
	running, owner := claimProtocolInit("claim-test-running")
	require.True(t, owner)

	other, otherOwner := claimProtocolInit("claim-test-other")
	require.True(t, otherOwner, "another id is claimed while the first is still initializing")
	finishProtocolInit("claim-test-other", other, nil)

	finishProtocolInit("claim-test-running", running, nil)
}

// TestFailedClaimReleasesTheId pins the failure path: an initialization that
// failed left no state, so the next constructor may claim the id and try again.
func TestFailedClaimReleasesTheId(t *testing.T) {
	const id = "claim-test-failure"
	claim, owner := claimProtocolInit(id)
	require.True(t, owner)

	claimed := make(chan *protocolInitClaim, 1)
	go func() {
		waiter, waiterOwner := claimProtocolInit(id)
		if waiterOwner {
			claimed <- nil
			return
		}
		claimed <- waiter
	}()

	waiter := <-claimed
	require.NotNil(t, waiter, "the second constructor must wait, not initialize again")

	finishProtocolInit(id, claim, errors.New("lookup failed"))
	<-waiter.done
	require.EqualError(t, waiter.err, "lookup failed")

	_, ownerAgain := claimProtocolInit(id)
	require.True(t, ownerAgain, "a failed initialization releases the id")
	finishProtocolInit(id, &protocolInitClaim{done: make(chan struct{})}, errors.New("cleanup"))
}

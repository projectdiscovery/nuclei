package signer

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func testRuntimeSigner(t *testing.T) *TemplateSigner {
	t.Helper()

	s, err := NewTemplateSignerFromFiles("testdata/ci.crt", "testdata/ci-private-key.pem")
	require.NoError(t, err)
	return s
}

// restoreDefaultVerifiers puts the default verifiers back after the test.
func restoreDefaultVerifiers(t *testing.T) {
	t.Helper()

	original := DefaultTemplateVerifiers
	t.Cleanup(func() {
		defaultVerifiersMu.Lock()
		DefaultTemplateVerifiers = original
		defaultVerifiersMu.Unlock()
	})
}

func TestAddSignerToDefaultRejectsNil(t *testing.T) {
	restoreDefaultVerifiers(t)

	before := len(DefaultVerifiers())
	require.Error(t, AddSignerToDefault(nil))
	require.Len(t, DefaultVerifiers(), before)
}

func TestDefaultVerifiersReturnsSnapshot(t *testing.T) {
	restoreDefaultVerifiers(t)
	s := testRuntimeSigner(t)

	snapshot := DefaultVerifiers()
	snapshotLen := len(snapshot)
	require.False(t, IsDefaultVerifier(s))

	require.NoError(t, AddSignerToDefault(s))
	require.Len(t, DefaultVerifiers(), snapshotLen+1)
	require.Len(t, snapshot, snapshotLen, "a snapshot taken earlier does not grow")
	require.NotContains(t, snapshot, s)
	require.True(t, IsDefaultVerifier(s))

	// changing the copy does not change the shared list
	snapshot[0] = nil
	require.NotNil(t, DefaultVerifiers()[0])
}

// TestDefaultVerifiersConcurrentAccess registers signers while other goroutines
// read the list, which is what the engine does while templates are compiled and
// a caller adds a signer. It fails under -race when the lock is missing.
func TestDefaultVerifiersConcurrentAccess(t *testing.T) {
	restoreDefaultVerifiers(t)
	s := testRuntimeSigner(t)
	before := len(DefaultVerifiers())

	const writers, readers, adds = 4, 8, 25
	var wg sync.WaitGroup
	for range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range adds {
				require.NoError(t, AddSignerToDefault(s))
			}
		}()
	}
	for range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range adds {
				for _, verifier := range DefaultVerifiers() {
					_ = verifier.Identifier()
				}
				_ = IsDefaultVerifier(s)
			}
		}()
	}
	wg.Wait()

	require.Len(t, DefaultVerifiers(), before+writers*adds, "no registration is lost")
}

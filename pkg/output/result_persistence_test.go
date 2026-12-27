package output

import (
	"errors"
	"fmt"
	"testing"
)

// IsResultNotPersisted is what the scan uses to tell a result it could not write
// from a template that failed on the target, so it has to survive the wrapping
// and joining the failure travels through on its way back to the target.
func TestIsResultNotPersisted(t *testing.T) {
	sink := errors.New("no space left on device")
	notPersisted := &ResultNotPersistedError{Err: sink}

	if IsResultNotPersisted(nil) {
		t.Fatal("a nil error is not a write failure")
	}
	if IsResultNotPersisted(sink) {
		t.Fatal("an ordinary error is not a write failure")
	}
	if !IsResultNotPersisted(notPersisted) {
		t.Fatal("the write failure was not recognised")
	}
	if !IsResultNotPersisted(fmt.Errorf("template ran: %w", notPersisted)) {
		t.Fatal("the write failure was lost when it was wrapped")
	}
	if !IsResultNotPersisted(errors.Join(errors.New("step failed"), notPersisted)) {
		t.Fatal("the write failure was lost when it was joined with another error")
	}
	if !errors.Is(notPersisted, sink) {
		t.Fatal("the sink error cannot be inspected through the write failure")
	}
}

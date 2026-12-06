package goexec

import (
	"strings"
	"testing"
)

func TestRedactorRemovesMixedCaseSecret(t *testing.T) {
	// A service that echoes the credential with different interior casing
	// must not leak it: only exact, all-lower and all-upper spellings were
	// redacted.
	r := &Redactor{secrets: []string{"S3cret-Pass"}}
	got := r.String("auth failed for s3cReT-pASS")
	if strings.Contains(got, "s3cReT-pASS") {
		t.Fatalf("mixed-case secret was not redacted: %q", got)
	}
}

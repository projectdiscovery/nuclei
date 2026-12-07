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

func TestRedactorKeepsInvalidUTF8Bytes(t *testing.T) {
	r := &Redactor{secrets: []string{"S3cret-Pass"}}

	// Output that is not valid UTF-8 and holds no secret must come back
	// byte for byte, not with the bad bytes turned into U+FFFD.
	noMatch := "banner \xff\xfe\x80 ready \xc3"
	if got := r.String(noMatch); got != noMatch {
		t.Fatalf("output without a match was altered: got %q, want %q", got, noMatch)
	}

	// Bytes around a redacted secret are kept as well.
	got := r.String("\xff pass=s3CRET-pass \x80")
	want := "\xff pass=" + redacted + " \x80"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRedactorDistinguishesMalformedBytesFromReplacementRune(t *testing.T) {
	r := &Redactor{secrets: []string{"pa\ufffdss"}}

	// A malformed byte is not the U+FFFD character a secret may contain.
	bad := "pa\xffss"
	if got := r.String(bad); got != bad {
		t.Fatalf("malformed byte was treated as U+FFFD: got %q, want %q", got, bad)
	}

	// A real U+FFFD in the output is the secret and is redacted.
	if got := r.String("pa\ufffdss"); got != redacted {
		t.Fatalf("real U+FFFD secret was not redacted: got %q", got)
	}
}

func TestRedactorRedactsSecretWithMalformedBytes(t *testing.T) {
	r := &Redactor{secrets: []string{"pa\xffss"}}

	// the same bytes in the output are the secret, and the bytes around stay raw
	got := r.String("\x80 login pa\xffss \xfe")
	want := "\x80 login " + redacted + " \xfe"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	// a different malformed byte, or a real U+FFFD, is not the secret
	for _, other := range []string{"pa\xfess", "pa\ufffdss"} {
		if got := r.String(other); got != other {
			t.Fatalf("%q was altered: got %q", other, got)
		}
	}
}

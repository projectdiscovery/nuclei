package output

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRedactorMasksTheDefaultCredentials guards the contract the debug and
// stored dumps depend on: the same keys the result writer masks are masked
// here, in the same shapes, so a header that is redacted in a result cannot
// print in full in a dump.
func TestRedactorMasksTheDefaultCredentials(t *testing.T) {
	redactor := NewRedactor(nil, false)

	dump := "GET /login HTTP/1.1\r\nAuthorization: Bearer S3CRET-TOKEN\r\nCookie: session=S3CRET-COOKIE\r\n\r\n"
	masked := redactor.Redact(dump)
	require.NotContains(t, masked, "S3CRET-TOKEN")
	require.NotContains(t, masked, "S3CRET-COOKIE")
	require.Contains(t, masked, "***")
	require.Contains(t, masked, "GET /login HTTP/1.1", "the request line is not a credential")

	// a response carries Set-Cookie
	masked = redactor.Redact("HTTP/1.1 200 OK\r\nSet-Cookie: session=S3CRET-SET\r\n\r\nbody")
	require.NotContains(t, masked, "S3CRET-SET")

	// a query value is masked for a key the user named with -redact, in the
	// query shape rather than the header one
	withQueryKey := NewRedactor([]string{"api_key"}, false)
	masked = withQueryKey.Redact("GET /v1/items?api_key=S3CRET-QUERY&page=2 HTTP/1.1")
	require.NotContains(t, masked, "S3CRET-QUERY")
	require.Contains(t, masked, "page=2", "the neighbouring parameter stays")
}

// TestRedactorHonoursNoRedactAndUserKeys keeps -no-redact and -redact meaning
// what they mean for results: the defaults go away, the user's keys do not.
func TestRedactorHonoursNoRedactAndUserKeys(t *testing.T) {
	dump := "Authorization: Bearer S3CRET-TOKEN\r\nX-Tenant-Key: S3CRET-TENANT\r\n"

	off := NewRedactor(nil, true)
	require.Contains(t, off.Redact(dump), "S3CRET-TOKEN", "-no-redact must leave the default keys alone")

	userKeys := NewRedactor([]string{"X-Tenant-Key"}, true)
	masked := userKeys.Redact(dump)
	require.Contains(t, masked, "S3CRET-TOKEN", "-no-redact still drops the default keys")
	require.NotContains(t, masked, "S3CRET-TENANT", "a -redact key is masked even with -no-redact")

	withDefaults := NewRedactor([]string{"X-Tenant-Key"}, false)
	masked = withDefaults.Redact(dump)
	require.NotContains(t, masked, "S3CRET-TOKEN")
	require.NotContains(t, masked, "S3CRET-TENANT")
}

// TestNilRedactorPassesTextThrough covers a caller that has no redactor: it must
// not panic and must not change the text.
func TestNilRedactorPassesTextThrough(t *testing.T) {
	var redactor *Redactor
	require.Equal(t, "Authorization: Bearer S3CRET-TOKEN", redactor.Redact("Authorization: Bearer S3CRET-TOKEN"))
}

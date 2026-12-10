package projectfile

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The interactsh host of a request is random, so the project file removes it
// before hashing: the same request sent twice has to hash the same, whatever
// correlation id was generated for it.
func TestCleanupDataNormalisesEveryInteractshToken(t *testing.T) {
	pf := &ProjectFile{}

	first := []byte("GET / HTTP/1.1\r\nHost: abc0def.oast.interact.sh\r\n\r\n")
	second := []byte("GET / HTTP/1.1\r\nHost: zyxwvut.oast.interact.sh\r\n\r\n")
	require.Equal(t, string(pf.cleanupData(first)), string(pf.cleanupData(second)))
	require.NotContains(t, string(pf.cleanupData(first)), "interact")

	// an id can carry any letter, digit, dash or underscore
	for _, host := range []string{
		"c0ffee.oast.interact.sh",
		"0.oast.interact.sh",
		"a-b_c.oast.interact.sh",
		"c0ffee1234.oast.interact.sh",
	} {
		request := []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
		cleaned := string(pf.cleanupData(request))
		require.NotContains(t, cleaned, "interact", host)
	}
}

// A host that only looks like one is left alone: the dot in the suffix is
// literal, so a scan of a similarly named host still hashes its own request.
func TestCleanupDataKeepsASimilarHost(t *testing.T) {
	pf := &ProjectFile{}

	request := []byte("GET / HTTP/1.1\r\nHost: foo.interactXsh.example\r\n\r\n")
	require.Contains(t, string(pf.cleanupData(request)), "interactXsh.example")
}

// The cache is the point of the normalisation: a request whose interactsh id
// was regenerated has to hit the response the first scan stored, and the user
// agent is ignored for the same reason.
func TestProjectFileHitsAcrossRegeneratedInteractshIDs(t *testing.T) {
	pf, err := New(&Options{Path: t.TempDir(), Cleanup: true})
	require.NoError(t, err)
	defer pf.Close()

	first := []byte("GET /x HTTP/1.1\r\nHost: abc0def.oast.interact.sh\r\nUser-Agent: nuclei/v3\r\n\r\n")
	second := []byte("GET /x HTTP/1.1\r\nHost: zyxwvut.oast.interact.sh\r\nUser-Agent: some-other-agent\r\n\r\n")

	response := &http.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       io.NopCloser(strings.NewReader("hello")),
	}
	require.NoError(t, pf.Set(first, response, []byte("hello")))

	cached, err := pf.Get(second)
	require.NoError(t, err)
	require.Equal(t, 200, cached.StatusCode)
}

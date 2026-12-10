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

// The server domain has to end the host. A name that merely ends in one of the
// domains is not an interactsh host, so it keeps its own request, and two such
// names must not collapse onto the same key.
func TestCleanupDataKeepsHostsThatOnlyEndInAServerDomain(t *testing.T) {
	pf := &ProjectFile{}

	for _, host := range []string{
		"shop.toast.me",
		"admin.toast.me",
		"www.boast.pro",
		"api.oast.media",
	} {
		request := []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
		require.Contains(t, string(pf.cleanupData(request)), "Host: "+host+"\r\n", host)
	}

	first := string(pf.cleanupData([]byte("GET / HTTP/1.1\r\nHost: shop.toast.me\r\n\r\n")))
	second := string(pf.cleanupData([]byte("GET / HTTP/1.1\r\nHost: admin.toast.me\r\n\r\n")))
	require.NotEqual(t, first, second)
}

// Every server domain in use is stripped whole, including one given with -iserver.
func TestCleanupDataStripsEveryServerDomain(t *testing.T) {
	pf := &ProjectFile{}
	for _, domain := range defaultInteractDomains {
		for _, host := range []string{
			domain,
			"c58bduhe008dovpvhvugaaaaaaaaaaaaa." + domain,
		} {
			request := []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
			require.Equal(t, "GET / HTTP/1.1\r\nHost: \r\n\r\n", string(pf.cleanupData(request)), host)
		}
	}

	custom, err := New(&Options{Path: t.TempDir(), Cleanup: true, InteractshURL: "https://my-oob.example.net"})
	require.NoError(t, err)
	defer custom.Close()

	request := []byte("GET / HTTP/1.1\r\nHost: c58bduhe008dovpvhvugaaaaaaaaaaaaa.my-oob.example.net\r\n\r\n")
	require.Equal(t, "GET / HTTP/1.1\r\nHost: \r\n\r\n", string(custom.cleanupData(request)))
}

// A match takes the character after the host with it, so two hosts one character
// apart ("a.oast.pro,b.oast.pro") left the second one in place. One call to the
// cleanup has to remove every server host in the value.
func TestCleanupDataStripsEveryServerHostInOneCall(t *testing.T) {
	pf := &ProjectFile{}

	pair := []byte("GET / HTTP/1.1\r\nHost: a.oast.pro,b.oast.pro\r\n\r\n")
	require.Equal(t, "GET / HTTP/1.1\r\nHost: ,\r\n\r\n", string(pf.cleanupData(pair)))

	chain := []byte("GET / HTTP/1.1\r\nHost: a.oast.pro,b.oast.pro,c.oast.pro,d.oast.pro\r\n\r\n")
	require.NotContains(t, string(pf.cleanupData(chain)), "oast")
}

// The repeat ends when the value stops changing: a value with no server host
// comes back exactly as it went in.
func TestCleanupDataLeavesAValueWithoutAServerHostUntouched(t *testing.T) {
	pf := &ProjectFile{}

	for _, value := range []string{
		"GET / HTTP/1.1\r\nHost: shop.toast.me\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: ,\r\n\r\n",
		"",
	} {
		require.Equal(t, value, string(pf.cleanupData([]byte(value))), value)
	}
}

// A host that continues past the server domain is not an interactsh host: the
// dot ends the name the same way the leading dot starts it, so nothing before
// the dot is taken. Two such hosts have to stay distinct, and the domain itself
// still strips.
func TestCleanupDataKeepsHostsThatContinuePastTheServerDomain(t *testing.T) {
	pf := &ProjectFile{}

	var cleaned []string
	for _, host := range []string{
		"a.oast.me.victim.com",
		"b.oast.me.victim.com",
	} {
		request := []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
		got := string(pf.cleanupData(request))
		require.Equal(t, string(request), got, host)
		cleaned = append(cleaned, got)
	}
	require.NotEqual(t, cleaned[0], cleaned[1])

	require.Equal(t, "GET / HTTP/1.1\r\nHost: \r\n\r\n",
		string(pf.cleanupData([]byte("GET / HTTP/1.1\r\nHost: id.oast.me\r\n\r\n"))))

	require.Equal(t, "GET / HTTP/1.1\r\nHost: ,\r\n\r\n",
		string(pf.cleanupData([]byte("GET / HTTP/1.1\r\nHost: a.oast.pro,b.oast.pro\r\n\r\n"))))
}

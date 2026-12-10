package httpclientpool

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// Host names are case-insensitive, so -fhr must follow a redirect that only
// changes the letter case of the host.
func TestCheckRedirectSameHostCaseChange(t *testing.T) {
	fn := makeCheckRedirectFunc(FollowSameHostRedirect, 10)
	via := []*http.Request{{URL: &url.URL{Scheme: "http", Host: "example.com"}}}
	req := &http.Request{URL: &url.URL{Scheme: "http", Host: "EXAMPLE.com"}}
	require.NoError(t, fn(req, via), "a redirect to the same host in different case must be followed")
}

package component

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestCookieComponentKeepsEveryCookie(t *testing.T) {
	tests := []struct {
		name, header, want string
	}{
		{
			name:   "values that Go does not accept",
			header: `sid=abc; consent={"ads":true}; name=José; path=a\b; theme="dark"; flag`,
			want:   `sid=abczz; consent={"ads":true}; name=José; path=a\b; theme=dark; flag=`,
		},
		{
			name:   "semicolon in a quoted value",
			header: `sid=abc; consent={"note":"a;b"}; lang=en`,
			want:   `sid=abczz; consent={"note":"a;b"}; lang=en`,
		},
		{
			name:   "same name with an accepted value",
			header: `sid=abc; session=good; session={"x":1}`,
			want:   `sid=abczz; session=good`,
		},
		{
			name:   "same name with a space before the equals sign",
			header: `sid=abc; session =good; session={"x":1}`,
			want:   `sid=abczz; session=good`,
		},
		{
			name:   "same name without a value",
			header: `sid=abc; session; session={"x":1}`,
			want:   `sid=abczz; session=`,
		},
		{
			name:   "cookie text in a quoted value",
			header: `sid=abc; consent="x; consent=off; z=y"; lang=en`,
			want:   `sid=abczz; consent="x; consent=off; z=y"; lang=en`,
		},
		{
			name:   "control byte in a value",
			header: "sid=abc; x=a\x01b",
			want:   `sid=abczz`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req, err := retryablehttp.NewRequest(http.MethodGet, "http://127.0.0.1", nil)
			require.NoError(t, err)
			req.Header.Set("Cookie", test.header)

			cookies := NewCookie()
			parsed, err := cookies.Parse(req)
			require.NoError(t, err)
			require.True(t, parsed)
			require.NoError(t, cookies.SetValue("sid", "abczz"))
			rebuilt, err := cookies.Rebuild()
			require.NoError(t, err)
			require.Equal(t, test.want, rebuilt.Header.Get("Cookie"))
		})
	}
}

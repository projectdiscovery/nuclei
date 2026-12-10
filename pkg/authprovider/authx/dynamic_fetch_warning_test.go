package authx

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/require"
)

type captureWriter struct {
	mu    sync.Mutex
	lines []string
}

func (c *captureWriter) Write(data []byte, _ levels.Level) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, string(data))
}

func (c *captureWriter) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.lines, "\n")
}

// A failed lazy fetch has no caller to report to, so it must at least be
// logged once instead of silently sending requests without the secret.
func TestDynamicLazyFetchFailureIsLoggedOnce(t *testing.T) {
	capture := &captureWriter{}
	gologger.DefaultLogger.SetWriter(capture)
	t.Cleanup(func() { gologger.DefaultLogger.SetWriter(writer.NewCLI()) })

	d := &Dynamic{TemplatePath: "login.yaml", Variables: []KV{{Key: "username", Value: "u"}}}
	require.NoError(t, d.Validate())
	d.SetLazyFetchCallback(func(_ *Dynamic) error { return errors.New("login failed") })

	require.Empty(t, d.GetStrategies())
	require.Empty(t, d.GetStrategies())

	// The logger is global: count the lines about this template, not all lines.
	var ours []string
	for _, line := range strings.Split(capture.text(), "\n") {
		if strings.Contains(line, "Could not fetch dynamic secret [login.yaml]") {
			ours = append(ours, line)
		}
	}
	require.Len(t, ours, 1)
	require.Contains(t, ours[0], "login failed")
}

func TestCookieValidateErrorNamesEntryNotValue(t *testing.T) {
	s := &Secret{Type: string(CookiesAuth), Domains: []string{"example.com"}, Cookies: []Cookie{
		{Key: "ok", Value: "1"},
		{Raw: "s3cr3t-session-value"},
	}}
	err := s.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "cookies[1]")
	require.NotContains(t, err.Error(), "s3cr3t-session-value")
}

// Validate must keep what Parse fills in; parsing a copy of the cookie lost it.
func TestSecretValidateKeepsParsedRawCookies(t *testing.T) {
	s := &Secret{Type: string(CookiesAuth), Domains: []string{"example.com"}, Cookies: []Cookie{
		{Raw: "session=abc123; Path=/; HttpOnly"},
	}}
	require.NoError(t, s.Validate())
	require.Equal(t, "session", s.Cookies[0].Key)
	require.Equal(t, "abc123", s.Cookies[0].Value)
}

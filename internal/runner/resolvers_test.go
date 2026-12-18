package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestLoadResolversNormalizesLines(t *testing.T) {
	file := filepath.Join(t.TempDir(), "resolvers.txt")
	content := "1.1.1.1\r\n  8.8.8.8:5353  \r\n\r\n   \n# comment\n2001:4860:4860::8888\n[2606:4700:4700::1111]\n[2606:4700:4700::1001]:5353\ndns.example.com\n"
	require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
	options := &types.Options{ResolversFile: file, Logger: gologger.DefaultLogger}
	loadResolvers(options)
	require.Equal(t, []string{
		"1.1.1.1:53",
		"8.8.8.8:5353",
		"[2001:4860:4860::8888]:53",
		"[2606:4700:4700::1111]:53",
		"[2606:4700:4700::1001]:5353",
		"dns.example.com:53",
	}, options.InternalResolversList)
}

// Protocol-prefixed lines are left as the file gave them: retryabledns strips
// the prefix and fills in its own default port, so nothing is added here.
func TestLoadResolversKeepsProtocolPrefixedLines(t *testing.T) {
	file := filepath.Join(t.TempDir(), "resolvers.txt")
	content := "udp:1.1.1.1\ntcp:8.8.8.8\ntcp:8.8.8.8:5353\ndoh:https://cloudflare-dns.com/dns-query\n"
	require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
	options := &types.Options{ResolversFile: file, Logger: gologger.DefaultLogger}
	loadResolvers(options)
	require.Equal(t, []string{
		"udp:1.1.1.1",
		"tcp:8.8.8.8",
		"tcp:8.8.8.8:5353",
		"doh:https://cloudflare-dns.com/dns-query",
	}, options.InternalResolversList)
}

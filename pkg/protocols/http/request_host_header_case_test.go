package http_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/textproto"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
)

// A Host override in the headers of a template must produce exactly one Host
// header however the name is spelled. net/http sends req.Host and only
// excludes a canonically spelled "Host" entry from Header, so "host" or "HOST"
// used to send two Host headers: the target's and the template's.
//
//nolint:paralleltest // testutils.Init state is shared
func TestTemplateHostHeaderSpellingSendsOneHostHeader(t *testing.T) {
	for _, spelling := range []string{"Host", "host", "HOST", "hOsT"} {
		t.Run(spelling, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = ln.Close() })

			var wire atomic.Value
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func(c net.Conn) {
						defer func() { _ = c.Close() }()
						tp := textproto.NewReader(bufio.NewReader(c))
						_, _ = tp.ReadLine()
						hdr, _ := tp.ReadMIMEHeader()
						wire.Store(hdr.Values("Host"))
						_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
					}(conn)
				}
			}()

			//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
			request := &httpprotocol.Request{
				ID:      "host-header-spelling",
				Path:    []string{"{{BaseURL}}/"},
				Headers: map[string]string{spelling: "custom.example"},
			}
			compileWithCache(t, request, newDownHostErrorsCache(false))

			err = request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), "http://"+ln.Addr().String()),
				make(output.InternalEvent), make(output.InternalEvent), func(*output.InternalWrappedEvent) {})
			require.NoError(t, err)

			hosts, ok := wire.Load().([]string)
			require.True(t, ok, "no request reached the server")
			require.Equal(t, []string{"custom.example"}, hosts, "the template Host override must be the only Host header on the wire")
		})
	}
}

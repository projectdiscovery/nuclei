package rsync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	rsynclib "github.com/projectdiscovery/go-rsync/rsync"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

const (
	rsyncMagicHeader    = "@RSYNCD:"
	rsyncClientGreeting = "@RSYNCD: 29\n"
	maxRsyncBannerBytes = 4096
)

type (
	// RsyncClient is a client for RSYNC servers.
	// Internally client uses https://github.com/gokrazy/rsync driver.
	// @example
	// ```javascript
	// const rsync = require('nuclei/rsync');
	// const client = new rsync.RsyncClient();
	// ```
	RsyncClient struct{}

	// IsRsyncResponse is the response from the IsRsync function.
	// this is returned by IsRsync function.
	// @example
	// ```javascript
	// const rsync = require('nuclei/rsync');
	// const isRsync = rsync.IsRsync('acme.com', 873);
	// log(toJSON(isRsync));
	// ```
	IsRsyncResponse struct {
		IsRsync bool
		Banner  string
	}

	// ListSharesResponse is the response from the ListShares function.
	// this is returned by ListShares function.
	// @example
	// ```javascript
	// const rsync = require('nuclei/rsync');
	// const client = new rsync.RsyncClient();
	// const listShares = client.ListShares('acme.com', 873);
	// log(toJSON(listShares));
	RsyncListResponse struct {
		Modules []string
		Files   []string
		Output  string
	}
)

func connectWithFastDialer(ctx context.Context, executionId string, host string, port int) (net.Conn, error) {
	dialer := protocolstate.GetDialersWithId(executionId)
	if dialer == nil {
		return nil, fmt.Errorf("dialers not initialized for %s", executionId)
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	return protocolstate.DialAllowedWithExecutionID(ctx, executionId, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

// IsRsync checks if a host is running a Rsync server.
// @example
// ```javascript
// const rsync = require('nuclei/rsync');
// const isRsync = rsync.IsRsync('acme.com', 873);
// log(toJSON(isRsync));
// ```
func IsRsync(ctx context.Context, host string, port int) (IsRsyncResponse, error) {
	if err := ctx.Err(); err != nil {
		return IsRsyncResponse{}, err
	}
	executionId, _ := ctx.Value("executionId").(string)

	type probeResult struct {
		resp IsRsyncResponse
		err  error
	}
	done := make(chan probeResult, 1)
	go func() {
		probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		resp, err := memoizedisRsync(probeCtx, executionId, host, port)
		done <- probeResult{resp: resp, err: err}
	}()

	select {
	case <-ctx.Done():
		return IsRsyncResponse{}, ctx.Err()
	case res := <-done:
		return res.resp, res.err
	}
}

// @memo
func isRsync(ctx context.Context, executionId string, host string, port int) (IsRsyncResponse, error) {
	timeout := 5 * time.Second
	conn, err := connectWithFastDialer(ctx, executionId, host, port)
	if err != nil {
		return IsRsyncResponse{}, err
	}
	defer func() {
		_ = conn.Close()
	}()

	return probeRsync(ctx, conn, timeout)
}

func probeRsync(ctx context.Context, conn net.Conn, timeout time.Duration) (IsRsyncResponse, error) {
	if err := ctx.Err(); err != nil {
		return IsRsyncResponse{}, err
	}
	// Only a cancelled ctx is reported as an error. Any other probe failure
	// (deadline setup, reset, broken pipe, timeout) means the peer did not
	// complete an rsync greeting, so it is a negative result, as on dev.
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		if ctx.Err() != nil {
			return IsRsyncResponse{}, ctx.Err()
		}
		return IsRsyncResponse{}, nil
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stop()

	if _, err := conn.Write([]byte(rsyncClientGreeting)); err != nil {
		if ctx.Err() != nil {
			return IsRsyncResponse{}, ctx.Err()
		}
		return IsRsyncResponse{}, nil
	}

	line, err := readRsyncGreetingLine(ctx, conn)
	if err != nil {
		return IsRsyncResponse{}, err
	}
	return parseRsyncBanner(line), nil
}

func readRsyncGreetingLine(ctx context.Context, conn net.Conn) (string, error) {
	var resp []byte
	buf := make([]byte, maxRsyncBannerBytes)

	for len(resp) < maxRsyncBannerBytes {
		n, err := conn.Read(buf[:maxRsyncBannerBytes-len(resp)])
		if n > 0 {
			chunk := buf[:n]
			// A complete greeting line takes precedence over any error
			// returned by the same read.
			if idx := bytes.IndexByte(chunk, '\n'); idx >= 0 {
				resp = append(resp, chunk[:idx]...)
				return string(resp), nil
			}
			resp = append(resp, chunk...)
		}
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if errors.Is(err, io.EOF) {
				return string(resp), nil
			}
			// Timeouts, resets and other read failures are a negative
			// result. An unterminated prefix is not promoted to a match.
			return "", nil
		}
		if len(resp) > 0 && !hasRsyncMagicPrefix(resp) {
			return string(resp), nil
		}
		if n == 0 {
			// A misbehaving conn that makes no progress is a negative result.
			return "", nil
		}
	}
	return string(resp), nil
}

func hasRsyncMagicPrefix(b []byte) bool {
	if len(b) >= len(rsyncMagicHeader) {
		return bytes.HasPrefix(b, []byte(rsyncMagicHeader))
	}
	return bytes.HasPrefix([]byte(rsyncMagicHeader), b)
}

func parseRsyncBanner(line string) IsRsyncResponse {
	if !strings.HasPrefix(line, rsyncMagicHeader) {
		return IsRsyncResponse{}
	}
	return IsRsyncResponse{
		IsRsync: true,
		Banner:  strings.TrimSpace(strings.TrimPrefix(line, rsyncMagicHeader)),
	}
}

// ListModules lists the modules of a Rsync server.
// @example
// ```javascript
// const rsync = require('nuclei/rsync');
// const client = new rsync.RsyncClient();
// const listModules = client.ListModules('acme.com', 873, 'username', 'password');
// log(toJSON(listModules));
// ```
func (c *RsyncClient) ListModules(ctx context.Context, host string, port int, username string, password string) (RsyncListResponse, error) {
	executionId := ctx.Value("executionId").(string)
	return listModules(executionId, host, port, username, password)
}

// ListShares lists the shares of a Rsync server.
// @example
// ```javascript
// const rsync = require('nuclei/rsync');
// const client = new rsync.RsyncClient();
// const listShares = client.ListFilesInModule('acme.com', 873, 'username', 'password', '/');
// log(toJSON(listShares));
// ```
func (c *RsyncClient) ListFilesInModule(ctx context.Context, host string, port int, username string, password string, module string) (RsyncListResponse, error) {
	executionId := ctx.Value("executionId").(string)
	return listFilesInModule(executionId, host, port, username, password, module)
}

func listModules(executionId string, host string, port int, username string, password string) (RsyncListResponse, error) {
	fastDialer := protocolstate.GetDialersWithId(executionId)
	if fastDialer == nil {
		return RsyncListResponse{}, fmt.Errorf("dialers not initialized for %s", executionId)
	}

	address := net.JoinHostPort(host, strconv.Itoa(port))

	// Create a bytes buffer for logging
	var logBuffer bytes.Buffer

	// Create a custom slog handler that writes to the buffer
	logHandler := slog.NewTextHandler(&logBuffer, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	})

	// Create a logger that writes to our buffer
	logger := slog.New(logHandler)

	sr, err := rsynclib.ListModules(address,
		rsynclib.WithClientAuth(username, password),
		rsynclib.WithLogger(logger),
		rsynclib.WithFastDialer(fastDialer.Fastdialer),
	)
	if err != nil {
		return RsyncListResponse{}, fmt.Errorf("connect failed: %v", err)
	}

	result := RsyncListResponse{
		Modules: make([]string, len(sr)),
		Output:  logBuffer.String(),
	}

	for i, item := range sr {
		result.Modules[i] = string(item.Name)
	}

	return result, nil
}

func listFilesInModule(executionId string, host string, port int, username string, password string, module string) (RsyncListResponse, error) {
	fastDialer := protocolstate.GetDialersWithId(executionId)
	if fastDialer == nil {
		return RsyncListResponse{}, fmt.Errorf("dialers not initialized for %s", executionId)
	}

	address := net.JoinHostPort(host, strconv.Itoa(port))

	// Create a bytes buffer for logging
	var logBuffer bytes.Buffer

	// Create a custom slog handler that writes to the buffer
	logHandler := slog.NewTextHandler(&logBuffer, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	})

	// Create a logger that writes to our buffer
	logger := slog.New(logHandler)

	sr, err := rsynclib.SocketClient(nil, address, module, ".",
		rsynclib.WithClientAuth(username, password),
		rsynclib.WithLogger(logger),
		rsynclib.WithFastDialer(fastDialer.Fastdialer),
	)
	if err != nil {
		return RsyncListResponse{}, fmt.Errorf("connect failed: %v", err)
	}

	// Try to list files to test authentication
	list, err := sr.List()
	if err != nil {
		return RsyncListResponse{}, fmt.Errorf("authentication failed: %v", err)
	}

	result := RsyncListResponse{
		Files:  make([]string, len(list)),
		Output: logBuffer.String(),
	}

	for i, item := range list {
		result.Files[i] = string(item.Path)
	}

	return result, nil
}

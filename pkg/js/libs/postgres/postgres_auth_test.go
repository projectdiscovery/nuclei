package postgres

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// authMode is how the fake server authenticates a client.
type authMode int

const (
	// authRequirePostgres accepts only the cleartext password "postgres", the
	// default of the official postgres image and of go-pg when PGPASSWORD is unset.
	authRequirePostgres authMode = iota
	// authTrust accepts the session without asking for a password.
	authTrust
)

type pgAttempt struct {
	params   map[string]string
	password string
	asked    bool
}

// issue8461Env plants every credential source that used to turn an empty
// template password into a successful login on a stock postgres container.
func issue8461Env(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	pgpass := filepath.Join(home, ".pgpass")
	require.NoError(t, os.WriteFile(pgpass, []byte("*:*:*:*:postgres\n"), 0o600))
	t.Setenv("HOME", home)
	t.Setenv("PGPASSFILE", pgpass)
	t.Setenv("PGPASSWORD", "postgres")
	t.Setenv("PGUSER", "postgres")
	t.Setenv("PGDATABASE", "postgres")
}

func writePG(conn net.Conn, typ byte, body string) error {
	header := []byte{typ, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(header[1:], uint32(len(body)+4))
	_, err := conn.Write(append(header, body...))
	return err
}

func readPG(conn net.Conn, startup bool) (byte, []byte, error) {
	n := 5
	if startup {
		n = 4
	}
	header := make([]byte, n)
	if _, err := io.ReadFull(conn, header); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(header[len(header)-4:])
	if length < 4 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	body := make([]byte, length-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return 0, nil, err
	}
	if startup {
		return 0, body, nil
	}
	return header[0], body, nil
}

func startupParams(body []byte) map[string]string {
	params := map[string]string{}
	if len(body) < 4 {
		return params
	}
	fields := strings.Split(string(body[4:]), "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i] == "" {
			continue
		}
		params[fields[i]] = fields[i+1]
	}
	return params
}

func select1Result(conn net.Conn) error {
	// RowDescription for one int4 column, then a single text-format value.
	row := []byte{0, 1}
	row = append(row, []byte("?column?")...)
	row = append(row, 0)
	row = append(row, 0, 0, 0, 0, 0, 0)
	row = binary.BigEndian.AppendUint32(row, 23)
	row = binary.BigEndian.AppendUint16(row, 4)
	row = append(row, 0xff, 0xff, 0xff, 0xff, 0, 0)
	if err := writePG(conn, 'T', string(row)); err != nil {
		return err
	}
	data := []byte{0, 1}
	data = binary.BigEndian.AppendUint32(data, 1)
	data = append(data, '1')
	if err := writePG(conn, 'D', string(data)); err != nil {
		return err
	}
	if err := writePG(conn, 'C', "SELECT 1\x00"); err != nil {
		return err
	}
	return writePG(conn, 'Z', "I")
}

// fakeAuthPostgres speaks enough of the frontend/backend protocol to accept or
// reject a login, and answers one simple query with SELECT 1.
// A startup parameter named executionId is refused the way PostgreSQL refuses
// an unknown GUC (42704).
func fakeAuthPostgres(t *testing.T, mode authMode) (int, <-chan pgAttempt) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	attempts := make(chan pgAttempt, 16)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, body, err := readPG(conn, true)
				if err != nil || len(body) < 4 {
					return
				}
				// SSLRequest: decline and read the real startup.
				if binary.BigEndian.Uint32(body) == 80877103 {
					if _, err := conn.Write([]byte{'N'}); err != nil {
						return
					}
					_, body, err = readPG(conn, true)
					if err != nil {
						return
					}
				}
				params := startupParams(body)
				attempt := pgAttempt{params: params}
				if _, ok := params["executionId"]; ok {
					attempts <- attempt
					_ = writePG(conn, 'E', "SERROR\x00C42704\x00Munrecognized configuration parameter \"executionId\"\x00\x00")
					return
				}

				if mode == authRequirePostgres {
					if err := writePG(conn, 'R', "\x00\x00\x00\x03"); err != nil {
						return
					}
					typ, pwbody, err := readPG(conn, false)
					if err != nil || typ != 'p' {
						attempts <- attempt
						return
					}
					attempt.asked = true
					attempt.password = strings.TrimSuffix(string(pwbody), "\x00")
					attempts <- attempt
					if attempt.password != "postgres" {
						_ = writePG(conn, 'E', "SFATAL\x00C28P01\x00Mpassword authentication failed\x00\x00")
						return
					}
				} else {
					attempts <- attempt
				}

				if err := writePG(conn, 'R', "\x00\x00\x00\x00"); err != nil {
					return
				}
				if err := writePG(conn, 'Z', "I"); err != nil {
					return
				}
				if _, _, err := readPG(conn, false); err != nil {
					return
				}
				_ = select1Result(conn)
			}(conn)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port, attempts
}

func initPostgresExec(t *testing.T) (context.Context, string) {
	t.Helper()
	executionID := t.Name()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: executionID}))
	t.Cleanup(func() { protocolstate.Close(executionID) })
	// The JS runtime stores executionId on the context that QueryContext sees.
	//nolint:staticcheck // Connect and ExecuteQuery read this string key.
	ctx := context.WithValue(context.Background(), "executionId", executionID)
	return ctx, executionID
}

// An empty password must not become the docker/go-pg default "postgres", even
// when that value is sitting in the operator environment. A server that only
// accepts "postgres" therefore rejects the login.
func TestEmptyPasswordDoesNotAuthenticateAsDockerDefault(t *testing.T) {
	issue8461Env(t)
	ctx, executionID := initPostgresExec(t)
	port, attempts := fakeAuthPostgres(t, authRequirePostgres)

	connected, err := connect(ctx, executionID, "127.0.0.1", port, "postgres", "", "postgres")
	require.NoError(t, err)
	require.False(t, connected)
	attempt := <-attempts
	require.Equal(t, "postgres", attempt.params["user"])
	require.Equal(t, "postgres", attempt.params["database"])
	_, sentExecutionID := attempt.params["executionId"]
	require.False(t, sentExecutionID)
	require.True(t, attempt.asked)
	require.Empty(t, attempt.password)

	connected, err = connect(ctx, executionID, "127.0.0.1", port, "postgres", "postgres", "postgres")
	require.NoError(t, err)
	require.True(t, connected)
	attempt = <-attempts
	require.Equal(t, "postgres", attempt.password)

	connected, err = connect(ctx, executionID, "127.0.0.1", port, "postgres", "wrongpw", "postgres")
	require.NoError(t, err)
	require.False(t, connected)
	attempt = <-attempts
	require.Equal(t, "wrongpw", attempt.password)
}

// Trust authentication is the case an empty password is supposed to report.
func TestEmptyPasswordSucceedsWhenServerTrusts(t *testing.T) {
	issue8461Env(t)
	ctx, executionID := initPostgresExec(t)
	port, attempts := fakeAuthPostgres(t, authTrust)

	connected, err := connect(ctx, executionID, "127.0.0.1", port, "postgres", "", "postgres")
	require.NoError(t, err)
	require.True(t, connected)
	attempt := <-attempts
	require.False(t, attempt.asked)
	_, sentExecutionID := attempt.params["executionId"]
	require.False(t, sentExecutionID)
}

// ExecuteQuery keeps executionId for the dialer. It must not be a startup
// parameter, or PostgreSQL rejects the session with 42704 before the query runs.
func TestExecuteQueryIgnoresExecutionIdParameter(t *testing.T) {
	issue8461Env(t)
	ctx, executionID := initPostgresExec(t)
	port, attempts := fakeAuthPostgres(t, authTrust)

	result, err := executeQuery(ctx, executionID, "127.0.0.1", port, "postgres", "postgres", "postgres", "select 1")
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, 1, result.Count)
	require.Equal(t, []string{"?column?"}, result.Columns)
	attempt := <-attempts
	_, sentExecutionID := attempt.params["executionId"]
	require.False(t, sentExecutionID)
	require.Equal(t, "postgres", attempt.params["user"])
	require.Equal(t, "postgres", attempt.params["database"])

	_, err = executeQuery(ctx, executionID, "127.0.0.1", port, "postgres", "", "postgres", "select 1")
	require.NoError(t, err)
	attempt = <-attempts
	_, sentExecutionID = attempt.params["executionId"]
	require.False(t, sentExecutionID)
}

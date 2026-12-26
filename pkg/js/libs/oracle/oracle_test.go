package oracle

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	go_ora "github.com/sijms/go-ora/v2"
	"github.com/stretchr/testify/require"
)

// outsideTemplatesPath returns an absolute path that is guaranteed to sit
// outside the sandbox allowlist on every OS. A Unix-style "/etc/..." literal is
// not absolute on Windows, so it would be resolved relative to the templates
// dir and fail with a "does not exist" error before the allowlist check ever
// runs. Rooting at the temp volume keeps it drive-qualified on Windows yet
// never inside the templates/temp/cwd roots.
func outsideTemplatesPath(name string) string {
	root := filepath.VolumeName(os.TempDir()) + string(os.PathSeparator)
	return filepath.Join(root, "nuclei-denied", name)
}

func TestSandboxDSNRejectsTraceFileOutsideTemplatesWithoutLFA(t *testing.T) {
	templatesDir := t.TempDir()
	restoreOracleTemplatesDir(t, templatesDir)

	executionID := t.Name()
	protocolstate.SetLfaAllowed(&types.Options{ExecutionId: executionID, AllowLocalFileAccess: false})

	traceFile := outsideTemplatesPath("nuclei-oracle-trace-test.log")
	dsn := go_ora.BuildUrl("127.0.0.1", 1521, "XE", "user", "pass", map[string]string{
		"TRACE FILE": traceFile,
	})

	_, err := protocolstate.SanitizeOracleDSN(executionID, dsn, &types.Options{ExecutionId: executionID, AllowLocalFileAccess: false})
	require.Error(t, err)
	require.Contains(t, err.Error(), "outside")
}

func TestConnectWithDSNRejectsTraceFileBeforeOracleOpen(t *testing.T) {
	templatesDir := t.TempDir()
	restoreOracleTemplatesDir(t, templatesDir)

	executionID := t.Name()
	protocolstate.SetLfaAllowed(&types.Options{ExecutionId: executionID, AllowLocalFileAccess: false})

	traceFile := outsideTemplatesPath("nuclei-oracle-connect-trace-test.log")
	dsn := go_ora.BuildUrl("127.0.0.1", 1521, "XE", "user", "pass", map[string]string{
		"TRACE FILE": traceFile,
	})

	ctx := context.WithValue(context.Background(), "executionId", executionID) // nolint:staticcheck
	_, err := (&OracleClient{}).ConnectWithDSN(ctx, dsn)
	require.Error(t, err)
	require.Contains(t, err.Error(), "outside")
}

func TestSandboxDSNNormalizesTraceOptionsWithinTemplatesWithoutLFA(t *testing.T) {
	templatesDir := t.TempDir()
	restoreOracleTemplatesDir(t, templatesDir)

	executionID := t.Name()
	protocolstate.SetLfaAllowed(&types.Options{ExecutionId: executionID, AllowLocalFileAccess: false})

	traceFile := filepath.Join(templatesDir, "trace.log")
	traceDir := filepath.Join(templatesDir, "trace-dir")
	dsn := go_ora.BuildUrl("127.0.0.1", 1521, "XE", "user", "pass", map[string]string{
		"TRACE FILE":      traceFile,
		"TRACE DIRECTORY": traceDir,
	})

	got, err := protocolstate.SanitizeOracleDSN(executionID, dsn, &types.Options{ExecutionId: executionID, AllowLocalFileAccess: false})
	require.NoError(t, err)

	cfg, err := go_ora.ParseConfig(got)
	require.NoError(t, err)
	require.Equal(t, traceFile, cfg.TraceFilePath)
	require.Equal(t, traceDir, cfg.TraceDir)
}

func TestSandboxDSNAllowsTraceFileWithinAllowedPathsWithLFA(t *testing.T) {
	templatesDir := t.TempDir()
	restoreOracleTemplatesDir(t, templatesDir)

	executionID := t.Name()
	protocolstate.SetLfaAllowed(&types.Options{ExecutionId: executionID, AllowLocalFileAccess: true})

	traceFile := filepath.Join(templatesDir, "trace.log")
	dsn := go_ora.BuildUrl("127.0.0.1", 1521, "XE", "user", "pass", map[string]string{
		"TRACE FILE": traceFile,
	})

	got, err := protocolstate.SanitizeOracleDSN(executionID, dsn, &types.Options{ExecutionId: executionID, AllowLocalFileAccess: true})
	require.NoError(t, err)

	cfg, err := go_ora.ParseConfig(got)
	require.NoError(t, err)
	require.Equal(t, traceFile, cfg.TraceFilePath)
}

func restoreOracleTemplatesDir(t *testing.T, templatesDir string) {
	t.Helper()

	oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.SetTemplatesDir(templatesDir)
	t.Cleanup(func() {
		config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})
}

func TestBuildOracleDSNMapsOptions(t *testing.T) {
	dsn, err := buildOracleDSN(OracleOptions{
		Host: "127.0.0.1", Port: 1521, ServiceName: "XE", Username: "user", Password: "pass",
	})
	require.NoError(t, err)

	cfg, err := go_ora.ParseConfig(dsn)
	require.NoError(t, err)
	require.Len(t, cfg.Servers, 1)
	require.Equal(t, "127.0.0.1", cfg.Servers[0].Addr)
	require.Equal(t, 1521, cfg.Servers[0].Port)
	require.Equal(t, "XE", cfg.ServiceName)
}

func TestBuildOracleDSNValidatesTarget(t *testing.T) {
	_, err := buildOracleDSN(OracleOptions{Port: 1521, ServiceName: "XE"})
	require.EqualError(t, err, "invalid host or port")
	_, err = buildOracleDSN(OracleOptions{Host: "127.0.0.1", Port: 1521})
	require.EqualError(t, err, "service name cannot be empty")
}

func TestConnectWithOptionsDeniesRestrictedLocalHostBeforeDial(t *testing.T) {
	executionID := t.Name()
	require.NoError(t, protocolstate.Init(&types.Options{
		ExecutionId:                executionID,
		RestrictLocalNetworkAccess: true,
	}))
	t.Cleanup(func() { protocolstate.Close(executionID) })

	ctx := context.WithValue(context.Background(), "executionId", executionID) // nolint:staticcheck
	connected, err := (&OracleClient{}).ConnectWithOptions(ctx, OracleOptions{
		Host: "127.0.0.1", Port: 1521, ServiceName: "XE", Username: "user", Password: "pass",
	})
	require.False(t, connected)
	require.Error(t, err)
	require.Contains(t, err.Error(), "network policy")
	require.Contains(t, err.Error(), "127.0.0.1")
}

// TestClientUsesDSNOfEachCall checks that one client reaches the host of each
// DSN it is given. A template that tries several hosts or credentials with one
// client must not keep using the first DSN.
func TestClientUsesDSNOfEachCall(t *testing.T) {
	executionID := t.Name()
	opts := &types.Options{ExecutionId: executionID}
	require.NoError(t, protocolstate.Init(opts))

	listen := func() (*atomic.Int32, int) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		hits := &atomic.Int32{}
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				hits.Add(1)
				_ = conn.Close()
			}
		}()
		return hits, ln.Addr().(*net.TCPAddr).Port
	}
	hitsA, portA := listen()
	hitsB, portB := listen()

	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), "executionId", executionID), 10*time.Second) // nolint:staticcheck
	defer cancel()
	client := &OracleClient{}

	_, _ = client.ConnectWithDSN(ctx, go_ora.BuildUrl("127.0.0.1", portA, "XE", "user", "pass", nil))
	require.Positive(t, hitsA.Load())
	require.Zero(t, hitsB.Load())

	_, _ = client.ConnectWithDSN(ctx, go_ora.BuildUrl("127.0.0.1", portB, "XE", "other", "secret", nil))
	require.Positive(t, hitsB.Load(), "the second DSN must reach its own host")
}

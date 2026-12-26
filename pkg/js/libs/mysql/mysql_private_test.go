package mysql

import (
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// initExecution sets up dialers for a fresh execution id: host checks fail
// closed without them.
func initExecution(t *testing.T, opts *types.Options) string {
	t.Helper()
	opts.ExecutionId = "mysql-" + t.Name()
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })
	return opts.ExecutionId
}

func TestBuildDSNMapsOptions(t *testing.T) {
	dsn, err := BuildDSN(MySQLOptions{
		Host: "127.0.0.1", Port: 3306, Username: "user", Password: "password",
		DbName: "app", Timeout: 7, RawQuery: "?tls=skip-verify",
	})
	require.NoError(t, err)

	cfg, err := mysql.ParseDSN(dsn)
	require.NoError(t, err)
	require.Equal(t, "nucleitcp", cfg.Net)
	require.Equal(t, "127.0.0.1:3306", cfg.Addr)
	require.Equal(t, "app", cfg.DBName)
	require.Equal(t, 7*time.Second, cfg.Timeout)
	require.Equal(t, "skip-verify", cfg.TLSConfig)
}

func TestBuildDSNRejectsMissingHostOrPort(t *testing.T) {
	_, err := BuildDSN(MySQLOptions{Port: 3306})
	require.EqualError(t, err, "invalid host or port")
	_, err = BuildDSN(MySQLOptions{Host: "127.0.0.1"})
	require.EqualError(t, err, "invalid host or port")
}

func TestBuildDSNRejectsNonTCPProtocol(t *testing.T) {
	_, err := BuildDSN(MySQLOptions{Host: "127.0.0.1", Port: 3306, Protocol: "unix"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported mysql protocol")
}

func TestSandboxDSNForcesNucleiTCP(t *testing.T) {
	executionID := initExecution(t, &types.Options{})
	got, err := sandboxDSN(executionID, "root:x@tcp(127.0.0.1:3306)/")
	require.NoError(t, err)

	cfg, err := mysql.ParseDSN(got)
	require.NoError(t, err)
	require.Equal(t, "nucleitcp", cfg.Net)
}

func TestSandboxDSNRejectsUnixSocket(t *testing.T) {
	_, err := sandboxDSN("", "root:x@unix(/var/run/mysqld.sock)/")
	require.Error(t, err)
	require.Contains(t, err.Error(), `unsupported mysql network "unix"`)
}

func TestOpenDBDeniesRestrictedLocalHost(t *testing.T) {
	executionID := initExecution(t, &types.Options{RestrictLocalNetworkAccess: true})

	_, err := openDB(executionID, "root:x@tcp(127.0.0.1:3306)/")
	require.Error(t, err)
	require.Contains(t, err.Error(), "network policy")
	require.Contains(t, err.Error(), "127.0.0.1")
}

func TestSandboxDSN(t *testing.T) {
	t.Run("strips allowAllFiles when lfa disabled", func(t *testing.T) {
		executionID := initExecution(t, &types.Options{})
		got, err := sandboxDSN(executionID, "root:x@nucleitcp(127.0.0.1:3306)/?allowAllFiles=true")
		require.NoError(t, err)

		cfg, err := mysql.ParseDSN(got)
		require.NoError(t, err)
		require.False(t, cfg.AllowAllFiles)
	})

	t.Run("strips allowAllFiles when lfa enabled", func(t *testing.T) {
		executionID := initExecution(t, &types.Options{AllowLocalFileAccess: true})
		got, err := sandboxDSN(executionID, "root:x@nucleitcp(127.0.0.1:3306)/?allowAllFiles=true")
		require.NoError(t, err)

		cfg, err := mysql.ParseDSN(got)
		require.NoError(t, err)
		require.False(t, cfg.AllowAllFiles, "-lfa must never disable the allowlist")
	})

	t.Run("leaves dsn without allowAllFiles untouched", func(t *testing.T) {
		executionID := initExecution(t, &types.Options{})
		got, err := sandboxDSN(executionID, "root:x@nucleitcp(127.0.0.1:3306)/")
		require.NoError(t, err)

		cfg, err := mysql.ParseDSN(got)
		require.NoError(t, err)
		require.False(t, cfg.AllowAllFiles)
	})

	t.Run("rewrites tcp to nucleitcp", func(t *testing.T) {
		executionID := initExecution(t, &types.Options{})
		got, err := sandboxDSN(executionID, "root:x@tcp(acme.com:3306)/")
		require.NoError(t, err)

		cfg, err := mysql.ParseDSN(got)
		require.NoError(t, err)
		require.Equal(t, "nucleitcp", cfg.Net)
		require.Equal(t, "acme.com:3306", cfg.Addr)
	})

	t.Run("rewrites tcp4 and tcp6 to nucleitcp", func(t *testing.T) {
		executionID := initExecution(t, &types.Options{})
		for _, netName := range []string{"tcp4", "tcp6"} {
			got, err := sandboxDSN(executionID, "root:x@"+netName+"(acme.com:3306)/")
			require.NoError(t, err)

			cfg, err := mysql.ParseDSN(got)
			require.NoError(t, err)
			require.Equal(t, "nucleitcp", cfg.Net)
			require.Equal(t, "acme.com:3306", cfg.Addr)
		}
	})

	t.Run("rejects unsupported network", func(t *testing.T) {
		executionID := initExecution(t, &types.Options{})
		_, err := sandboxDSN(executionID, "root:x@udp(acme.com:3306)/")
		require.Error(t, err)
		require.Contains(t, err.Error(), "udp")
	})

	t.Run("errors on invalid dsn", func(t *testing.T) {
		_, err := sandboxDSN("", "::not-a-dsn::")
		require.Error(t, err)
	})

	t.Run("denies host without initialized dialers", func(t *testing.T) {
		_, err := sandboxDSN("mysql-uninitialized", "root:x@tcp(acme.com:3306)/")
		require.Error(t, err)
	})

	t.Run("denies loopback tcp when lna enabled", func(t *testing.T) {
		executionID := initExecution(t, &types.Options{RestrictLocalNetworkAccess: true})
		_, err := sandboxDSN(executionID, "vuser:vpass@tcp(127.0.0.1:3306)/vdb")
		require.Error(t, err)
		require.Contains(t, err.Error(), "127.0.0.1")
	})

	t.Run("denies loopback variants when lna enabled", func(t *testing.T) {
		executionID := initExecution(t, &types.Options{RestrictLocalNetworkAccess: true})
		for _, dsn := range []string{
			"vuser:vpass@tcp4(127.0.0.1:3306)/vdb",
			"vuser:vpass@tcp6([::1]:3306)/vdb",
			"vuser:vpass@tcp([::ffff:127.0.0.1]:3306)/vdb",
		} {
			_, err := sandboxDSN(executionID, dsn)
			require.Error(t, err, dsn)
		}
	})

	t.Run("denies unix socket when lna enabled", func(t *testing.T) {
		executionID := initExecution(t, &types.Options{RestrictLocalNetworkAccess: true})
		_, err := sandboxDSN(executionID, "vuser:vpass@unix(/tmp/nuclei-mysql-lna.sock)/vdb")
		require.Error(t, err)
		require.Contains(t, err.Error(), `unsupported mysql network "unix"`)
	})
}

// BuildDSN used to QueryEscape the user name, but the driver does not
// unescape it, so "svc+ops" reached the server as "svc%2Bops". The database
// name is unescaped by the driver, so it has to be escaped here.
func TestBuildDSNRoundTrip(t *testing.T) {
	tests := []struct {
		name, user, pass, db string
	}{
		{"plain", "root", "secret", "app"},
		{"plus and at in user", "svc+ops@corp", "pw", "app"},
		{"space and percent in user", "a b%", "pw", ""},
		{"awkward password", "root", `p:@/?#%&=+ `, "app"},
		{"database needing escape", "root", "pw", "my db?x/y%"},
	}
	executionID := initExecution(t, &types.Options{})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dsn, err := BuildDSN(MySQLOptions{Host: "127.0.0.1", Port: 3306, Username: tt.user, Password: tt.pass, DbName: tt.db})
			require.NoError(t, err)
			sandboxed, err := sandboxDSN(executionID, dsn)
			require.NoError(t, err)
			cfg, err := mysql.ParseDSN(sandboxed)
			require.NoError(t, err)
			require.Equal(t, tt.user, cfg.User)
			require.Equal(t, tt.pass, cfg.Passwd)
			require.Equal(t, tt.db, cfg.DBName)
			require.Equal(t, "127.0.0.1:3306", cfg.Addr)
		})
	}

	t.Run("colon in user is refused", func(t *testing.T) {
		_, err := BuildDSN(MySQLOptions{Host: "127.0.0.1", Port: 3306, Username: "a:b", Password: "pw"})
		require.Error(t, err)
	})
}

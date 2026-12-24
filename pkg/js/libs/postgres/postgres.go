package postgres

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/praetorian-inc/fingerprintx/pkg/plugins"
	postgres "github.com/praetorian-inc/fingerprintx/pkg/plugins/services/postgresql"
	utils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils/pgwrap"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

const (
	postgresTLSConfigKey = "nuclei-postgres-insecure"
	postgresTLSMode      = "pqgo-" + postgresTLSConfigKey
)

func init() {
	if err := pq.RegisterTLSConfig(postgresTLSConfigKey, postgresTLSConfig()); err != nil {
		panic(err)
	}
}

func postgresTLSConfig() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // codeql[go/disabled-certificate-check]
		MinVersion:         tls.VersionTLS12,
	}
}

type (
	// PGClient is a client for Postgres database.
	// Internally client uses lib/pq driver.
	// @example
	// ```javascript
	// const postgres = require('nuclei/postgres');
	// const client = new postgres.PGClient;
	// ```
	PGClient struct{}

	// PostgresOptions defines the connection options for a Postgres database.
	PostgresOptions struct {
		Host     string
		Port     int
		Username string
		Password string
		DbName   string
		Timeout  int    // Timeout is in seconds.
		SSLMode  string // SSLMode is "disable" by default, or "require", "verify-ca", or "verify-full". Every TLS mode encrypts without verifying the certificate chain or hostname.
	}
)

// IsPostgres checks if the given host and port are running Postgres database.
// If connection is successful, it returns true.
// If connection is unsuccessful, it returns false and error.
// @example
// ```javascript
// const postgres = require('nuclei/postgres');
// const isPostgres = postgres.IsPostgres('acme.com', 5432);
// ```
func (c *PGClient) IsPostgres(ctx context.Context, host string, port int) (bool, error) {
	executionId := ctx.Value("executionId").(string)
	// todo: why this is exposed? Service fingerprint should be automatic
	return memoizedisPostgres(ctx, executionId, host, port)
}

// @memo
func isPostgres(ctx context.Context, executionId string, host string, port int) (bool, error) {
	timeout := 10 * time.Second

	if !protocolstate.IsHostAllowed(executionId, host) {
		return false, protocolstate.ErrHostDenied.Msgf(host)
	}
	dialer := protocolstate.GetDialersWithId(executionId)
	if dialer == nil {
		return false, fmt.Errorf("dialers not initialized for %s", executionId)
	}

	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	conn, err := protocolstate.DialAllowedWithExecutionID(ctx, executionId, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false, err
	}
	defer func() {
		_ = conn.Close()
	}()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	plugin := &postgres.POSTGRESPlugin{}
	service, err := plugin.Run(conn, timeout, plugins.Target{Host: host})
	if err != nil {
		return false, err
	}
	if service == nil {
		return false, nil
	}
	return true, nil
}

// Connect connects to Postgres database using given credentials.
//
// Deprecated: prefer ConnectWithOptions for new templates.
// If connection is successful, it returns true.
// If connection is unsuccessful, it returns false and error.
// The connection is closed after the function returns.
// @example
// ```javascript
// const postgres = require('nuclei/postgres');
// const client = new postgres.PGClient;
// const connected = client.Connect('acme.com', 5432, 'username', 'password');
// ```
func (c *PGClient) Connect(ctx context.Context, host string, port int, username string, password string) (bool, error) {
	ok, err := c.IsPostgres(ctx, host, port)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, fmt.Errorf("not a postgres service")
	}
	executionId := ctx.Value("executionId").(string)
	return memoizedconnect(ctx, executionId, host, port, username, password, "postgres")
}

// ConnectWithOptions connects to Postgres using the supplied connection options.
func (c *PGClient) ConnectWithOptions(ctx context.Context, opts PostgresOptions) (bool, error) {
	if opts.Host == "" || opts.Port <= 0 {
		return false, fmt.Errorf("invalid host or port")
	}
	sslMode, err := postgresSSLMode(opts.SSLMode)
	if err != nil {
		return false, err
	}
	opts.SSLMode = sslMode
	ok, err := c.IsPostgres(ctx, opts.Host, opts.Port)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, fmt.Errorf("not a postgres service")
	}
	executionId := ctx.Value("executionId").(string)
	return connectWithOptions(ctx, executionId, opts)
}

// ExecuteQuery connects to Postgres database using given credentials and database name.
// and executes a query on the db.
// If connection is successful, it returns the result of the query.
// @example
// ```javascript
// const postgres = require('nuclei/postgres');
// const client = new postgres.PGClient;
// const result = client.ExecuteQuery('acme.com', 5432, 'username', 'password', 'dbname', 'select * from users');
// log(to_json(result));
// ```
func (c *PGClient) ExecuteQuery(ctx context.Context, host string, port int, username string, password string, dbName string, query string) (*utils.SQLResult, error) {
	ok, err := c.IsPostgres(ctx, host, port)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("not a postgres service")
	}

	executionId := ctx.Value("executionId").(string)

	return memoizedexecuteQuery(ctx, executionId, host, port, username, password, dbName, query)
}

// @memo
func executeQuery(ctx context.Context, executionId string, host string, port int, username string, password string, dbName string, query string) (*utils.SQLResult, error) {
	if !protocolstate.IsHostAllowed(executionId, host) {
		// host is not valid according to network policy
		return nil, protocolstate.ErrHostDenied.Msgf(host)
	}

	// executionId selects the dialer. It is not a connection parameter: PostgreSQL
	// rejects an unknown startup GUC with SQLSTATE 42704.
	connStr := buildPostgresDSN(host, port, username, password, dbName)
	db, err := pgwrap.OpenDB(ctx, executionId, connStr)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = db.Close()
	}()

	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	resp, err := utils.UnmarshalSQLRows(rows)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// buildPostgresDSN returns a lib/pq key=value connection string. user, password, dbname, service and passfile
// are always set, also when empty: lib/pq fills unset values from the scanner's environment (PGUSER, PGPASSWORD,
// PGDATABASE), a service file (PGSERVICE) and ~/.pgpass (PGPASSFILE), which sends the operator's credentials to the target.
// An empty password stays empty, so Connect succeeds only when the server accepts that login.
func buildPostgresDSN(host string, port int, username, password, dbName string) string {
	return buildPostgresDSNWithOptions(PostgresOptions{
		Host: host, Port: port, Username: username, Password: password, DbName: dbName,
	})
}

func buildPostgresDSNWithOptions(opts PostgresOptions) string {
	if opts.SSLMode == "" {
		opts.SSLMode = "disable"
	}
	quote := strings.NewReplacer(`\`, `\\`, `'`, `\'`)
	type parameter struct{ key, value string }
	params := []parameter{
		{"host", strings.TrimSuffix(strings.TrimPrefix(opts.Host, "["), "]")},
		{"port", strconv.Itoa(opts.Port)},
		{"user", opts.Username},
		{"password", opts.Password},
		{"dbname", opts.DbName},
		{"sslmode", opts.SSLMode},
		{"connect_timeout", strconv.Itoa(int(postgresTimeout(opts.Timeout) / time.Second))},
		{"service", ""},
		{"options", ""},
		{"application_name", ""},
		// a path below a file never exists, so no password file is read
		{"passfile", filepath.Join(os.DevNull, "pgpass")},
	}
	if opts.SSLMode != "disable" {
		params = append(params,
			parameter{"ssl_min_protocol_version", "TLSv1.2"},
			parameter{"sslcert", filepath.Join(os.DevNull, "postgresql.crt")},
		)
	}
	kvs := make([]string, 0, len(params))
	for _, param := range params {
		kvs = append(kvs, param.key+"='"+quote.Replace(param.value)+"'")
	}
	return strings.Join(kvs, " ")
}

// ConnectWithDB connects to Postgres database using given credentials and database name.
//
// Deprecated: prefer ConnectWithOptions for new templates.
// If connection is successful, it returns true.
// If connection is unsuccessful, it returns false and error.
// The connection is closed after the function returns.
// @example
// ```javascript
// const postgres = require('nuclei/postgres');
// const client = new postgres.PGClient;
// const connected = client.ConnectWithDB('acme.com', 5432, 'username', 'password', 'dbname');
// ```
func (c *PGClient) ConnectWithDB(ctx context.Context, host string, port int, username string, password string, dbName string) (bool, error) {
	ok, err := c.IsPostgres(ctx, host, port)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, fmt.Errorf("not a postgres service")
	}

	executionId := ctx.Value("executionId").(string)

	return memoizedconnect(ctx, executionId, host, port, username, password, dbName)
}

// @memo
func connect(ctx context.Context, executionId string, host string, port int, username string, password string, dbName string) (bool, error) {
	return connectWithOptions(ctx, executionId, PostgresOptions{
		Host: host, Port: port, Username: username, Password: password, DbName: dbName,
	})
}

func connectWithOptions(ctx context.Context, executionId string, opts PostgresOptions) (bool, error) {
	if opts.Host == "" || opts.Port <= 0 {
		return false, fmt.Errorf("invalid host or port")
	}

	if !protocolstate.IsHostAllowed(executionId, opts.Host) {
		// host is not valid according to network policy
		return false, protocolstate.ErrHostDenied.Msgf(opts.Host)
	}

	execCtx, cancel := context.WithTimeout(ctx, postgresTimeout(opts.Timeout))
	defer cancel()

	// Credentials come only from the arguments; see buildPostgresDSN.
	db, err := pgwrap.OpenDB(execCtx, executionId, buildPostgresDSNWithOptions(opts))
	if err != nil {
		return false, err
	}
	defer func() {
		_ = db.Close()
	}()

	_, err = db.ExecContext(execCtx, "select 1")
	if err != nil {
		switch true {
		case strings.Contains(err.Error(), "connect: connection refused"):
			fallthrough
		case strings.Contains(err.Error(), "no pg_hba.conf entry for host"):
			fallthrough
		case strings.Contains(err.Error(), "network unreachable"):
			fallthrough
		case strings.Contains(err.Error(), "reset"):
			fallthrough
		case strings.Contains(err.Error(), "i/o timeout"):
			return false, err
		}
		return false, nil
	}
	return true, nil
}

func postgresTimeout(timeout int) time.Duration {
	if timeout > 0 {
		return time.Duration(timeout) * time.Second
	}
	return 10 * time.Second
}

func postgresSSLMode(sslMode string) (string, error) {
	switch sslMode {
	case "", "disable":
		return "disable", nil
	case "require", "verify-ca", "verify-full":
		// Scanner targets often use self-signed certificates, so every TLS mode
		// encrypts without verifying the certificate chain or hostname.
		return postgresTLSMode, nil
	case "allow", "prefer":
		return "", fmt.Errorf("postgres sslmode %q is unsupported: TLS fallback is unavailable", sslMode)
	default:
		return "", fmt.Errorf("unsupported postgres sslmode %q", sslMode)
	}
}

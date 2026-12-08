package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/vardump"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/zmap/zgrab2/lib/ssh"
)

type (
	// SSHClient is a client for SSH servers.
	// Internally client uses github.com/zmap/zgrab2/lib/ssh driver.
	// @example
	// ```javascript
	// const ssh = require('nuclei/ssh');
	// const client = new ssh.SSHClient();
	// ```
	SSHClient struct {
		// connection is nil when no connection is open.
		connection *ssh.Client
		timeout    time.Duration
		// runTimeout bounds opening the session and starting the command in
		// each Run; it is the timeout the connection was made with.
		runTimeout time.Duration
	}
)

// precompiled regex patterns
var (
	passwordQuestionPattern = regexp.MustCompile(`(?i)(pass(word|phrase|code)?|pin)`)
	usernameQuestionPattern = regexp.MustCompile(`(?i)(user(name)?|login)`)
)

// SetTimeout sets the timeout for the SSH connection in seconds
// @example
// ```javascript
// const ssh = require('nuclei/ssh');
// const client = new ssh.SSHClient();
// client.SetTimeout(10);
// ```
func (c *SSHClient) SetTimeout(sec int) {
	c.timeout = time.Duration(sec) * time.Second
}

// Connect tries to connect to provided host and port
// with provided username and password with ssh.
// Returns state of connection and error. If error is not nil,
// state will be false
// @example
// ```javascript
// const ssh = require('nuclei/ssh');
// const client = new ssh.SSHClient();
// const connected = client.Connect('acme.com', 22, 'username', 'password');
// ```
func (c *SSHClient) Connect(ctx context.Context, host string, port int, username, password string) (bool, error) {
	executionId := ctx.Value("executionId").(string)
	opts := &connectOptions{
		Host:        host,
		Port:        port,
		User:        username,
		Password:    password,
		Timeout:     c.timeout,
		ExecutionId: executionId,
	}
	conn, err := connect(ctx, opts)
	if err != nil {
		return false, err
	}
	c.replaceConnection(conn)
	c.runTimeout = opts.Timeout

	return true, nil
}

// ConnectWithKey tries to connect to provided host and port
// with provided username and private_key.
// Returns state of connection and error. If error is not nil,
// state will be false
// @example
// ```javascript
// const ssh = require('nuclei/ssh');
// const client = new ssh.SSHClient();
// const privateKey = `-----BEGIN RSA PRIVATE KEY----- ...`;
// const connected = client.ConnectWithKey('acme.com', 22, 'username', privateKey);
// ```
func (c *SSHClient) ConnectWithKey(ctx context.Context, host string, port int, username, key string) (bool, error) {
	executionId := ctx.Value("executionId").(string)
	opts := &connectOptions{
		Host:        host,
		Port:        port,
		User:        username,
		PrivateKey:  key,
		Timeout:     c.timeout,
		ExecutionId: executionId,
	}
	conn, err := connect(ctx, opts)
	if err != nil {
		return false, err
	}
	c.replaceConnection(conn)
	c.runTimeout = opts.Timeout

	return true, nil
}

// ConnectSSHInfoMode tries to connect to provided host and port
// with provided host and port
// Returns HandshakeLog and error. If error is not nil,
// state will be false
// HandshakeLog is a struct that contains information about the
// ssh connection
// @example
// ```javascript
// const ssh = require('nuclei/ssh');
// const client = new ssh.SSHClient();
// const info = client.ConnectSSHInfoMode('acme.com', 22);
// log(to_json(info));
// ```
func (c *SSHClient) ConnectSSHInfoMode(ctx context.Context, host string, port int) (*ssh.HandshakeLog, error) {
	executionId := ctx.Value("executionId").(string)
	return memoizedconnectSSHInfoMode(ctx, &connectOptions{
		Host:        host,
		Port:        port,
		ExecutionId: executionId,
	})
}

// Run tries to open a new SSH session, then tries to execute
// the provided command in said session
// Returns string and error. If error is not nil,
// state will be false
// The string contains the command output
// @example
// ```javascript
// const ssh = require('nuclei/ssh');
// const client = new ssh.SSHClient();
// client.Connect('acme.com', 22, 'username', 'password');
// const output = client.Run('id');
// log(output);
// ```
func (c *SSHClient) Run(cmd string) (string, error) {
	if c.connection == nil {
		return "", errkit.New("no connection")
	}
	// connect clears the handshake deadline so established sessions live on, so
	// bound opening the session and starting the command here: a server that
	// never answers the channel open or the exec request would otherwise hold
	// this call, and the JS concurrency slot it runs in, forever. The command
	// itself may run longer than the timeout.
	var setup *time.Timer
	if c.runTimeout > 0 {
		conn := c.connection
		setup = time.AfterFunc(c.runTimeout, func() { _ = conn.Close() })
	}
	session, err := c.connection.NewSession()
	if err != nil {
		if setup != nil {
			setup.Stop()
		}
		return "", err
	}
	defer func() {
		_ = session.Close()
	}()

	var stdout bytes.Buffer
	session.Stdout = &stdout
	err = session.Start(cmd)
	if setup != nil && !setup.Stop() {
		return "", errkit.New("timed out starting the ssh command")
	}
	if err != nil {
		return "", err
	}
	if err := session.Wait(); err != nil {
		return "", err
	}

	return stdout.String(), nil
}

// replaceConnection stores conn and closes the connection it replaces, so
// connecting again with the same client does not leak the previous socket.
func (c *SSHClient) replaceConnection(conn *ssh.Client) {
	if c.connection != nil {
		_ = c.connection.Close()
	}
	c.connection = conn
}

// Close closes the SSH connection and destroys the client
// Returns the success state and error. If error is not nil,
// state will be false. Close does nothing and returns true
// if no connection is open.
// @example
// ```javascript
// const ssh = require('nuclei/ssh');
// const client = new ssh.SSHClient();
// client.Connect('acme.com', 22, 'username', 'password');
// const closed = client.Close();
// ```
func (c *SSHClient) Close() (bool, error) {
	if c.connection == nil {
		return true, nil
	}

	err := c.connection.Close()
	c.connection = nil

	if err != nil {
		return false, err
	}

	return true, nil
}

// unexported functions
type connectOptions struct {
	Host        string
	Port        int
	User        string
	Password    string
	PrivateKey  string
	Timeout     time.Duration // default 10s
	ExecutionId string
}

func (c *connectOptions) validate() error {
	if c.Host == "" {
		return errkit.New("host is required")
	}
	if c.Port <= 0 {
		return errkit.New("port is required")
	}
	if !protocolstate.IsHostAllowed(c.ExecutionId, c.Host) {
		// host is not valid according to network policy
		return protocolstate.ErrHostDenied.Msgf(c.Host)
	}
	if c.Timeout == 0 {
		c.Timeout = 10 * time.Second
	}
	return nil
}

// errSSHInfoCacheMiss allows cache lookups without sharing an in-flight handshake.
var errSSHInfoCacheMiss = errors.New("SSH info cache miss")

// memoizedconnectSSHInfoMode reuses completed successes while keeping each
// uncached handshake independently cancellable. Cache publication is best effort.
func memoizedconnectSSHInfoMode(ctx context.Context, opts *connectOptions) (*ssh.HandshakeLog, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	hash := "connectSSHInfoMode:" + fmt.Sprint(opts)
	value, err, _ := protocolstate.Memoizer.Do(hash, func() (interface{}, error) {
		return nil, errSSHInfoCacheMiss
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err == nil {
		return value.(*ssh.HandshakeLog), nil
	}
	// Each cache miss owns its connection, so canceling one caller cannot close
	// another caller's handshake. Only completed successes are shared.
	data, err := connectSSHInfoMode(ctx, opts)
	if err != nil {
		return nil, err
	}
	// A concurrent cache lookup may share this short call and return a cache
	// miss. Caching is best effort; the completed handshake still succeeded.
	_, _, _ = protocolstate.Memoizer.Do(hash, func() (interface{}, error) {
		return data, nil
	})
	return data, nil
}

// connectSSHInfoMode collects handshake information and closes its connection
// when the caller cancels or the configured network timeout expires.
func connectSSHInfoMode(ctx context.Context, opts *connectOptions) (*ssh.HandshakeLog, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}

	data := new(ssh.HandshakeLog)

	sshConfig := ssh.MakeSSHConfig()
	sshConfig.Timeout = opts.Timeout
	sshConfig.ConnLog = data
	sshConfig.DontAuthenticate = true
	sshConfig.BannerCallback = func(banner string) error {
		data.Banner = strings.TrimSpace(banner)
		return nil
	}
	host := strings.TrimSuffix(strings.TrimPrefix(opts.Host, "["), "]")
	rhost := net.JoinHostPort(host, strconv.Itoa(opts.Port))
	dialCtx, cancelDial := context.WithTimeout(ctx, sshConfig.Timeout)
	conn, err := protocolstate.DialAllowedWithExecutionID(dialCtx, opts.ExecutionId, "tcp", rhost)
	cancelDial()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(sshConfig.Timeout)); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	sshConn, _, _, err := ssh.NewClientConn(conn, rhost, sshConfig)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = sshConn.Close() }()

	return data, nil
}

func connect(ctx context.Context, opts *connectOptions) (*ssh.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := opts.validate(); err != nil {
		return nil, err
	}

	conf := &ssh.ClientConfig{
		User:    opts.User,
		Auth:    []ssh.AuthMethod{},
		Timeout: opts.Timeout,
	}

	if len(opts.Password) > 0 {
		conf.Auth = append(conf.Auth, ssh.Password(opts.Password))

		cb := func(user, instruction string, questions []string, echos []bool) (answers []string, err error) {
			answers = make([]string, len(questions))
			filledCount := 0
			for i, question := range questions {
				challenge := map[string]any{"user": user, "instruction": instruction, "question": question, "echo": echos[i]}
				gologger.Debug().Msgf("SSH keyboard-interactive question %d/%d: %s", i+1, len(questions), vardump.DumpVariables(challenge))
				if !echos[i] && passwordQuestionPattern.MatchString(question) {
					answers[i] = opts.Password
					filledCount++
				} else if echos[i] && usernameQuestionPattern.MatchString(question) {
					answers[i] = opts.User
					filledCount++
				}
			}
			gologger.Debug().Msgf("SSH keyboard-interactive: %d/%d questions filled", filledCount, len(questions))
			return answers, nil
		}
		conf.Auth = append(conf.Auth, ssh.KeyboardInteractiveChallenge(cb))
	}

	if len(opts.PrivateKey) > 0 {
		signer, err := ssh.ParsePrivateKey([]byte(opts.PrivateKey))
		if err != nil {
			return nil, err
		}
		conf.Auth = append(conf.Auth, ssh.PublicKeys(signer))
	}

	host := strings.TrimSuffix(strings.TrimPrefix(opts.Host, "["), "]")
	rhost := net.JoinHostPort(host, strconv.Itoa(opts.Port))
	dialCtx, cancelDial := context.WithTimeout(ctx, opts.Timeout)
	conn, err := protocolstate.DialAllowedWithExecutionID(dialCtx, opts.ExecutionId, "tcp", rhost)
	cancelDial()
	if err != nil {
		return nil, err
	}
	// Bound the handshake by the timeout and by ctx, then clear the deadline so
	// the established session does not die when the handshake budget runs out.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(opts.Timeout)); err != nil {
		stop()
		_ = conn.Close()
		return nil, err
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, rhost, conf)
	if !stop() && ctx.Err() != nil {
		if err == nil {
			_ = sshConn.Close()
		}
		return nil, ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = sshConn.Close()
		return nil, err
	}
	return ssh.NewClient(sshConn, chans, reqs), nil
}

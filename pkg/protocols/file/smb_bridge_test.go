package file

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestGetInputPathsSMBDeniesHost(t *testing.T) {
	execID := "file-smb-getpaths-deny"
	require.NoError(t, protocolstate.Init(&types.Options{
		ExecutionId:    execID,
		ExcludeTargets: []string{"203.0.113.52"},
	}))
	t.Cleanup(func() { protocolstate.Close(execID) })

	req := &Request{
		SMBUser:     "auditor",
		SMBPassword: "secret",
		options: &protocols.ExecutorOptions{
			Options: &types.Options{ExecutionId: execID},
		},
	}
	// Directory target dials during enumeration so host policy applies here.
	err := req.getInputPaths(context.Background(), `\\203.0.113.52\backup\`, func(string) error {
		t.Fatal("callback must not run when host is denied")
		return nil
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "203.0.113.52")
}

func TestGetInputPathsSMBRequiresExecutionID(t *testing.T) {
	req := &Request{SMBUser: "u", SMBPassword: "p"}
	err := req.getInputPaths(context.Background(), `\\fs01\backup\`, func(string) error { return nil })
	require.Error(t, err)
	require.Contains(t, err.Error(), "execution id")
}

func TestGetInputPathsSMBSingleFileNoDial(t *testing.T) {
	req := &Request{} // no execution id / options
	var got []string
	err := req.getInputPaths(context.Background(), `\\fs01\backup\a.txt`, func(path string) error {
		got = append(got, path)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{`\\fs01\backup\a.txt`}, got)
}

func TestReadSMBFileRejectsDirectory(t *testing.T) {
	execID := "file-smb-read-dir"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })

	req := &Request{
		options: &protocols.ExecutorOptions{
			Options: &types.Options{ExecutionId: execID},
		},
	}
	_, err := req.readSMBFileFrom(context.Background(), `\\fs01\backup`, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "directory")
}

func TestReadSMBFileRequiresExecutionID(t *testing.T) {
	req := &Request{}
	_, err := req.readSMBFileFrom(context.Background(), `\\fs01\backup\a.txt`, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "execution id")
}

func TestReadSMBFileDeniesHost(t *testing.T) {
	execID := "file-smb-read-deny"
	require.NoError(t, protocolstate.Init(&types.Options{
		ExecutionId:    execID,
		ExcludeTargets: []string{"203.0.113.53"},
	}))
	t.Cleanup(func() { protocolstate.Close(execID) })

	req := &Request{
		SMBUser:     "u",
		SMBPassword: "p",
		options: &protocols.ExecutorOptions{
			Options: &types.Options{ExecutionId: execID},
		},
	}
	_, err := req.readSMBFileFrom(context.Background(), `\\203.0.113.53\backup\a.txt`, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "203.0.113.53")
}

func TestEnumerateSMBInputsSingleFileCallback(t *testing.T) {
	target, err := ParseSMBTarget(`\\fs01\backup\docs\a.txt`)
	require.NoError(t, err)
	require.Equal(t, `\\fs01\backup\docs\a.txt`, target.Display())
	require.False(t, isDirectorySMBTarget(target.Display()))
}

func TestIsDirectorySMBTargetSubdirTrailingSlash(t *testing.T) {
	require.True(t, isDirectorySMBTarget(`\\fs01\backup\docs\`))
	require.True(t, isDirectorySMBTarget(`smb://fs01/backup/docs/`))
	require.False(t, isDirectorySMBTarget(`\\fs01\backup\docs\a.txt`))
}

func TestSMBPortOverride(t *testing.T) {
	req := &Request{SMBPort: 1445}
	require.Equal(t, 1445, req.smbPort(&SMBTarget{Port: 445}))
	req = &Request{}
	require.Equal(t, 445, req.smbPort(&SMBTarget{}))
	require.Equal(t, 139, req.smbPort(&SMBTarget{Port: 139}))
}

func TestReadTargetKeepsURLPortAndCreds(t *testing.T) {
	req := &Request{SMBUser: "template-user", SMBPassword: "template-pass"}
	input := `smb://CORP;auditor@fs01:1445/backup/a.txt`
	root, err := ParseSMBTarget(input)
	require.NoError(t, err)
	// The password is set on a plain struct, as a URL without one cannot carry it.
	root.Password = "root-pass"

	var paths []string
	require.NoError(t, req.getInputPaths(context.Background(), input, func(path string) error {
		paths = append(paths, path)
		return nil
	}))
	require.Equal(t, []string{`\\fs01\backup\a.txt`}, paths)

	target, err := ParseSMBTarget(paths[0])
	require.NoError(t, err)
	inheritSMBConnection(target, root)
	require.Equal(t, 1445, req.smbPort(target))
	creds := req.resolveSMBCreds(target)
	require.Equal(t, "auditor", creds.User)
	require.Equal(t, "root-pass", creds.Password)
	require.Equal(t, "CORP", creds.Domain)

	// A path on another host keeps its own settings.
	other, err := ParseSMBTarget(`\\fs02\backup\a.txt`)
	require.NoError(t, err)
	inheritSMBConnection(other, root)
	require.Equal(t, 445, req.smbPort(other))
	require.Equal(t, "template-user", req.resolveSMBCreds(other).User)

	// A UNC root names no port or credentials, so the template ones apply.
	uncRoot, err := ParseSMBTarget(`\\fs01\backup\`)
	require.NoError(t, err)
	plain, err := ParseSMBTarget(`\\fs01\backup\a.txt`)
	require.NoError(t, err)
	inheritSMBConnection(plain, uncRoot)
	require.Equal(t, 445, req.smbPort(plain))
	require.Equal(t, "template-user", req.resolveSMBCreds(plain).User)
	inheritSMBConnection(plain, nil)
	require.Equal(t, 445, req.smbPort(plain))
}

func TestExecuteWithResultsSMBPreservesURLPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	var dials atomic.Int32
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			dials.Add(1)
			_ = conn.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	execID := "file-smb-url-port-dial"
	opts := &types.Options{
		ExecutionId: execID,
		BulkSize:    1,
	}
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(execID) })

	req := &Request{
		ID:         "testing-smb-url-port",
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators:  newMockOperator(),
	}
	executerOpts := testutils.NewMockExecuterOptions(opts, &testutils.TemplateInfo{
		ID:   req.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	t.Cleanup(executerOpts.RateLimiter.Stop)
	require.NoError(t, req.Compile(executerOpts))

	target := fmt.Sprintf("smb://127.0.0.1:%d/share/a.txt", port)
	ctxArgs := contextargs.NewWithInput(context.Background(), target)
	_ = req.ExecuteWithResults(ctxArgs, nil, nil, func(*output.InternalWrappedEvent) {})

	require.Equal(t, int32(1), dials.Load(), "ExecuteWithResults should dial the port from the smb:// URL")
}

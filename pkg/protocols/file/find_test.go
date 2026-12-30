package file

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	permissionutil "github.com/projectdiscovery/utils/permission"
)

func TestFindInputPaths(t *testing.T) {
	options := testutils.DefaultOptions

	testutils.Init(options)
	templateID := "testing-file"
	request := &Request{
		ID:          templateID,
		MaxSize:     "1Gb",
		NoRecursive: false,
		Extensions:  []string{"all", ".lock"},
		DenyList:    []string{".go"},
		Operators:   newMockOperator(),
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	err := request.Compile(executerOpts)
	require.Nil(t, err, "could not compile file request")

	tempDir, err := os.MkdirTemp("", "test-*")
	require.Nil(t, err, "could not create temporary directory")
	defer func() {
		_ = os.RemoveAll(tempDir)
	}()

	files := map[string]string{
		"test.go":           "TEST",
		"config.yaml":       "TEST",
		"final.yaml":        "TEST",
		"image_ignored.png": "TEST",
		"test.js":           "TEST",
	}
	for k, v := range files {
		err = os.WriteFile(filepath.Join(tempDir, k), []byte(v), permissionutil.TempFilePermission)
		require.Nil(t, err, "could not write temporary file")
	}
	expected := []string{"config.yaml", "final.yaml", "test.js"}
	got := []string{}
	err = request.getInputPaths(context.Background(), tempDir+"/*", func(item string) error {
		base := filepath.Base(item)
		got = append(got, base)
		return nil
	})
	require.Nil(t, err, "could not get input paths for glob")
	require.ElementsMatch(t, expected, got, "could not get correct file matches for glob")

	got = []string{}
	err = request.getInputPaths(context.Background(), tempDir, func(item string) error {
		base := filepath.Base(item)
		got = append(got, base)
		return nil
	})
	require.Nil(t, err, "could not get input paths for directory")
	require.ElementsMatch(t, expected, got, "could not get correct file matches for directory")
}

func TestGetInputPathsStopsWhenContextCancelled(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)
	request := &Request{
		ID:         "testing-file",
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators:  newMockOperator(),
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-file",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	tempDir := t.TempDir()
	for i := 0; i < 20; i++ {
		require.NoError(t, os.WriteFile(filepath.Join(tempDir, fmt.Sprintf("%d.txt", i)), []byte("TEST"), permissionutil.TempFilePermission))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := request.getInputPaths(ctx, tempDir, func(string) error {
		t.Fatal("must not enumerate after cancel")
		return nil
	})
	require.ErrorIs(t, err, context.Canceled)
}

func TestGetInputPathsStopsOnCallbackError(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)
	request := &Request{
		ID:         "testing-file",
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators:  newMockOperator(),
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-file",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	tempDir := t.TempDir()
	for i := 0; i < 20; i++ {
		require.NoError(t, os.WriteFile(filepath.Join(tempDir, fmt.Sprintf("%d.txt", i)), []byte("TEST"), permissionutil.TempFilePermission))
	}

	seen := 0
	err := request.getInputPaths(context.Background(), tempDir, func(string) error {
		seen++
		return context.Canceled
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, seen)
}

func TestValidatePathExtensionsAreCaseInsensitive(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	compile := func(extensions []string, denyList ...string) *Request {
		request := &Request{
			ID:         "testing-file",
			MaxSize:    "1Gb",
			Extensions: extensions,
			DenyList:   denyList,
			Operators:  newMockOperator(),
		}
		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   "testing-file",
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
		})
		require.Nil(t, request.Compile(executerOpts), "could not compile file request")
		return request
	}

	// the default denylist skips images regardless of the extension case
	request := compile([]string{"all"})
	require.False(t, request.validatePath("/data", "/data/photo.jpg", false))
	require.False(t, request.validatePath("/data", "/data/PHOTO.JPG", false))
	require.True(t, request.validatePath("/data", "/data/notes.txt", false))

	// an extension allowlist matches files written in any case
	request = compile([]string{"txt"})
	require.True(t, request.validatePath("/data", "/data/notes.txt", false))
	require.True(t, request.validatePath("/data", "/data/NOTES.TXT", false))
	require.False(t, request.validatePath("/data", "/data/notes.md", false))

	// configured extension denylist entries match in any case
	request = compile([]string{"all"}, ".BIN")
	require.False(t, request.validatePath("/data", "/data/report.BIN", false))
	require.False(t, request.validatePath("/data", "/data/report.bin", false))

	// filename denylist entries stay case-sensitive
	request = compile([]string{"all"}, ".env.Production")
	require.False(t, request.validatePath("/data", "/data/.env.Production", false))
	require.True(t, request.validatePath("/data", "/data/.env.production", false))
}

func TestGetInputPathsSMBValidatesPath(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	compile := func(extensions, denyList []string, mimeType bool) *Request {
		request := &Request{
			ID:         "testing-smb-file",
			MaxSize:    "1Gb",
			Extensions: extensions,
			DenyList:   denyList,
			MimeType:   mimeType,
			Operators:  newMockOperator(),
		}
		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   "testing-smb-file",
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
		})
		require.NoError(t, request.Compile(executerOpts))
		return request
	}

	collect := func(t *testing.T, request *Request, target string) []string {
		t.Helper()
		var got []string
		err := request.getInputPaths(context.Background(), target, func(item string) error {
			got = append(got, item)
			return nil
		})
		require.NoError(t, err)
		return got
	}

	t.Run("allowed extension passes", func(t *testing.T) {
		req := compile([]string{".txt"}, nil, false)
		require.Equal(t, []string{`\\fs01\share\a.txt`}, collect(t, req, "//fs01/share/a.txt"))
		require.Equal(t, []string{`\\fs01\share\NOTES.TXT`}, collect(t, req, `\\fs01\share\NOTES.TXT`))
	})

	t.Run("unlisted extension is rejected", func(t *testing.T) {
		req := compile([]string{".txt"}, nil, false)
		require.Empty(t, collect(t, req, "//fs01/share/a.log"))
	})

	t.Run("template extension denylist is enforced", func(t *testing.T) {
		req := compile([]string{"all"}, []string{".log"}, false)
		require.Empty(t, collect(t, req, "//fs01/share/a.log"))
		require.Empty(t, collect(t, req, "//fs01/share/A.LOG"))
		require.Equal(t, []string{`\\fs01\share\a.txt`}, collect(t, req, "//fs01/share/a.txt"))
	})

	t.Run("template filename denylist wins over extension allowlist", func(t *testing.T) {
		req := compile([]string{".log"}, []string{"a.log"}, false)
		require.Empty(t, collect(t, req, "//fs01/share/a.log"))
		require.Equal(t, []string{`\\fs01\share\b.log`}, collect(t, req, "//fs01/share/b.log"))
	})

	t.Run("template directory denylist is enforced", func(t *testing.T) {
		req := compile([]string{".txt"}, []string{"private"}, false)
		require.Empty(t, collect(t, req, `\\fs01\share\private\secret.txt`))
		require.Equal(t, []string{`\\fs01\share\public\notes.txt`}, collect(t, req, `\\fs01\share\public\notes.txt`))

		// Directory-base validation resolves relative directory and file denylist
		// entries below the enumerated SMB directory target.
		base := smbValidationBasePath(`\\fs01\share\docs\`)
		require.False(t, req.validateSMBPath(base, `\\fs01\share\docs\private\secret.txt`))
		require.True(t, req.validateSMBPath(base, `\\fs01\share\docs\public\notes.txt`))

		relReq := compile([]string{".txt"}, []string{"private/secret.txt"}, false)
		require.False(t, relReq.validateSMBPath(base, `\\fs01\share\docs\private\secret.txt`))
		require.True(t, relReq.validateSMBPath(base, `\\fs01\share\docs\public\ok.txt`))
	})

	t.Run("default denylist applies with extensions all", func(t *testing.T) {
		req := compile([]string{"all"}, nil, false)
		require.Empty(t, collect(t, req, "//fs01/share/a.png"))
		require.Empty(t, collect(t, req, "//fs01/share/PHOTO.JPG"))
		require.Equal(t, []string{`\\fs01\share\a.txt`}, collect(t, req, "//fs01/share/a.txt"))
	})

	t.Run("explicit UNC path denylist is enforced", func(t *testing.T) {
		req := compile([]string{"all"}, []string{`\\fs01\share\secret.txt`}, false)
		require.Empty(t, collect(t, req, "//fs01/share/secret.txt"))
		require.Equal(t, []string{`\\fs01\share\other.txt`}, collect(t, req, "//fs01/share/other.txt"))
	})

	t.Run("SMB-form file and directory denylist entries are enforced", func(t *testing.T) {
		for _, rule := range []string{
			`\\fs01\share\private`, `//fs01/share/private`, `smb://fs01/share/private`, `//fs01/share/private/`,
			`//fs01/share/private/secret.txt`, `smb://fs01/share/private/secret.txt`, `\\FS01\share\private\secret.txt`,
			`\\fs01\share\Private`, `//fs01/SHARE/PRIVATE/`, `//fs01/share/private/SECRET.txt`, `smb://fs01/share/Private/Secret.TXT`,
		} {
			req := compile([]string{"all"}, []string{rule}, false)
			require.Empty(t, collect(t, req, `\\fs01\share\private\secret.txt`), rule)
			require.Empty(t, collect(t, req, "smb://fs01/share/private/secret.txt"), rule)
			require.Equal(t, []string{`\\fs01\share\privateer\a.txt`}, collect(t, req, "//fs01/share/privateer/a.txt"), rule)
			require.Equal(t, []string{`\\fs02\share\private\secret.txt`}, collect(t, req, "//fs02/share/private/secret.txt"), rule)
			require.Equal(t, []string{`\\fs01\other\private\secret.txt`}, collect(t, req, "//fs01/other/private/secret.txt"), rule)
		}
	})

	t.Run("smb URL targets are validated", func(t *testing.T) {
		require.Empty(t, collect(t, compile([]string{".txt"}, nil, false), "smb://fs01/share/a.log"))
		require.Empty(t, collect(t, compile([]string{"all"}, nil, false), "smb://fs01/share/a.png"))
		require.Equal(t, []string{`\\fs01\share\a.txt`}, collect(t, compile([]string{".txt"}, nil, false), "smb://fs01/share/a.txt"))
	})

	t.Run("mime-type allowlist does not drop SMB files while still enforcing path denylist", func(t *testing.T) {
		req := compile([]string{"image/png"}, []string{"private", "blocked.png"}, true)
		require.Equal(t, []string{`\\fs01\share\logo.png`}, collect(t, req, "//fs01/share/logo.png"))
		require.Equal(t, []string{`\\fs01\share\blob.dat`}, collect(t, req, "//fs01/share/blob.dat"))
		require.Empty(t, collect(t, req, "//fs01/share/private/secret.png"))
		require.Empty(t, collect(t, req, "//fs01/share/blocked.png"))

		mixedReq := compile([]string{".conf", "image/png"}, nil, true)
		require.Equal(t, []string{`\\fs01\share\logo.png`}, collect(t, mixedReq, "//fs01/share/logo.png"))
		require.Equal(t, []string{`\\fs01\share\blob.dat`}, collect(t, mixedReq, "//fs01/share/blob.dat"))
	})

	t.Run("mime-type enabled does not read local filesystem for SMB paths", func(t *testing.T) {
		localDir := t.TempDir()
		localPNG := filepath.Join(localDir, "disguised.txt")
		pngBytes := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52}
		require.NoError(t, os.WriteFile(localPNG, pngBytes, 0o600))

		// Remote share-relative path mirrors localPNG; path-only validation must
		// not read local disk bytes to evaluate MIME rules.
		req := compile([]string{".txt"}, []string{"image/png"}, true)
		remoteTarget := "//fs01/share/" + strings.TrimPrefix(filepath.ToSlash(localPNG), "/")
		got := collect(t, req, remoteTarget)
		require.Len(t, got, 1)
	})
}

func TestSMBListedChildDisplayKeepsDirectory(t *testing.T) {
	dir, err := ParseSMBTarget("//fs01/share/docs/sub/")
	require.NoError(t, err)
	require.Equal(t, `\\fs01\share\docs\sub\a.txt`, smbListedChildDisplay(dir, "a.txt"))

	root, err := ParseSMBTarget("//fs01/share/")
	require.NoError(t, err)
	require.Equal(t, `\\fs01\share\a.txt`, smbListedChildDisplay(root, "a.txt"))
}

func TestExecuteWithResultsSMBRespectsFiltersWithoutDialing(t *testing.T) {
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
	execID := "file-smb-filter-no-dial"
	opts := &types.Options{
		ExecutionId: execID,
		BulkSize:    1,
	}
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(execID) })

	compile := func(extensions, denyList []string) *Request {
		request := &Request{
			ID:         "testing-smb-exec",
			MaxSize:    "1Gb",
			Extensions: extensions,
			DenyList:   denyList,
			SMBPort:    port,
			Operators:  newMockOperator(),
		}
		executerOpts := testutils.NewMockExecuterOptions(opts, &testutils.TemplateInfo{
			ID:   "testing-smb-exec",
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
		})
		require.NoError(t, request.Compile(executerOpts))
		return request
	}

	run := func(req *Request, target string) {
		ctxArgs := contextargs.NewWithInput(context.Background(), target)
		_ = req.ExecuteWithResults(ctxArgs, nil, nil, func(*output.InternalWrappedEvent) {})
	}

	// Filtered-out targets must not dial SMB at all.
	run(compile([]string{".txt"}, nil), "//127.0.0.1/share/a.log")
	run(compile([]string{"all"}, []string{".log"}), "//127.0.0.1/share/a.log")
	run(compile([]string{".log"}, []string{"a.log"}), "//127.0.0.1/share/a.log")
	run(compile([]string{"all"}, nil), "//127.0.0.1/share/a.png")
	require.Zero(t, dials.Load(), "filtered SMB targets should not dial")

	// Positive control: an allowed target reaches readSMBFile and dials once.
	run(compile([]string{".txt"}, nil), "//127.0.0.1/share/a.txt")
	require.Equal(t, int32(1), dials.Load(), "allowed SMB target should dial once")
}

package network

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/portutil"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

func TestResolvePort(t *testing.T) {
	tests := []struct {
		input    string
		expected string
		wantErr  bool
	}{
		{input: "80", expected: "80"},
		{input: "443", expected: "443"},
		{input: "ftp", expected: "21"},
		{input: "ssh", expected: "22"},
		{input: "smtp", expected: "25"},
		{input: "http", expected: "80"},
		{input: "https", expected: "443"},
		{input: "mysql", expected: "3306"},
		{input: "0", wantErr: true},
		{input: "65536", wantErr: true},
		{input: "nonsense", wantErr: true},
		{input: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := portutil.ResolvePort(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.expected, got)
		})
	}
}

func TestCompileWithServiceName(t *testing.T) {
	options := testutils.DefaultOptions

	testutils.Init(options)
	templateID := "testing-network-service"
	request := &Request{
		ID:       templateID,
		Address:  []string{"{{Host}}"},
		Port:     "ftp,ssh",
		ReadSize: 1024,
		Inputs:   []*Input{{Data: "test-data"}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	err := request.Compile(executerOpts)
	require.NoError(t, err)
	require.Equal(t, []string{"21", "22"}, request.ports)
}

func TestCompileDeduplicatesPorts(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	tests := []struct {
		name string
		port string
		want []string
	}{
		{name: "service aliases", port: "ftp, 21, ssh, 22", want: []string{"21", "22"}},
		{name: "numeric forms", port: "80, 080, +80", want: []string{"80"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			templateID := "testing-network-dedup"
			request := &Request{
				ID:       templateID,
				Address:  []string{"{{Host}}"},
				Port:     tt.port,
				ReadSize: 1024,
				Inputs:   []*Input{{Data: "test-data"}},
			}
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID:   templateID,
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
			})
			require.NoError(t, request.Compile(executerOpts))
			require.Equal(t, tt.want, request.ports)
		})
	}
}

// Compile refuses a read-size below -1, because any negative size other than -1
// (read all) would panic the read allocation at scan time. -1 and a positive
// size still compile.
func TestCompileRejectsReadSizeBelowMinusOne(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	templateID := "testing-network-readsize"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	newRequest := func(readSize int) *Request {
		return &Request{
			ID:       templateID,
			Address:  []string{"{{Host}}"},
			Port:     "80",
			ReadSize: readSize,
			Inputs:   []*Input{{Data: "test-data"}},
		}
	}

	err := newRequest(-2).Compile(executerOpts)
	require.ErrorContains(t, err, "invalid read-size")

	require.NoError(t, newRequest(-1).Compile(executerOpts))
	require.NoError(t, newRequest(1024).Compile(executerOpts))
}

// Compile keeps accepting the positive sizes that worked before, including
// reads above 8 MiB, and refuses a read-size or per-input read above
// maxReadSize.
func TestCompileRejectsReadSizeAboveMax(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	templateID := "testing-network-readsize-max"
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	newRequest := func(readSize, inputRead int) *Request {
		return &Request{
			ID:       templateID,
			Address:  []string{"{{Host}}"},
			Port:     "80",
			ReadSize: readSize,
			Inputs:   []*Input{{Data: "test-data", Read: inputRead}},
		}
	}

	require.NoError(t, newRequest(8388608, 0).Compile(executerOpts))
	require.NoError(t, newRequest(16777216, 0).Compile(executerOpts))
	require.NoError(t, newRequest(0, 8388608).Compile(executerOpts))
	require.NoError(t, newRequest(0, 16777216).Compile(executerOpts))
	require.NoError(t, newRequest(maxReadSize, 0).Compile(executerOpts))
	require.ErrorContains(t, newRequest(maxReadSize+1, 0).Compile(executerOpts), "invalid read-size")
	require.NoError(t, newRequest(0, maxReadSize).Compile(executerOpts))
	require.ErrorContains(t, newRequest(0, maxReadSize+1).Compile(executerOpts), "invalid read")

	// read-all replaces the size with -1 before the read, so the size is not
	// used and a large one is not refused.
	readAll := newRequest(maxReadSize+1, 0)
	readAll.ReadAll = true
	require.NoError(t, readAll.Compile(executerOpts))
}

func TestRequestsIncludesPayloadExecutions(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	request := &Request{
		ID:      "testing-network-payload-count",
		Address: []string{"{{Host}}"},
		Port:    "ftp,2121",
		Inputs:  []*Input{{Data: "USER {{username}}\r\nPASS {{password}}\r\n"}},
		AttackType: generators.AttackTypeHolder{
			Value: generators.ClusterBombAttack,
		},
		Payloads: map[string]interface{}{
			"username": []string{"admin", "root"},
			"password": []string{"password", "toor", "guest"},
		},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})

	require.NoError(t, request.Compile(executerOpts))
	require.Equal(t, 12, request.Requests(), "two ports times six payload combinations")
}

func TestNetworkCompileMake(t *testing.T) {
	options := testutils.DefaultOptions

	testutils.Init(options)
	templateID := "testing-network"
	request := &Request{
		ID:       templateID,
		Address:  []string{"tls://{{Host}}:443"},
		ReadSize: 1024,
		Inputs:   []*Input{{Data: "test-data"}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	err := request.Compile(executerOpts)
	require.Nil(t, err, "could not compile network request")

	require.Equal(t, 1, len(request.addresses), "could not get correct number of input address")
	t.Run("check-tls-with-port", func(t *testing.T) {
		require.True(t, request.addresses[0].tls, "could not get correct port for host")
	})
}

//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestCompileAppliesTLSPerAddress(t *testing.T) {
	options := testutils.DefaultOptions

	testutils.Init(options)

	templateID := "testing-network-tls-per-address"
	request := &Request{
		ID:       templateID,
		Address:  []string{"{{Host}}:80", "tls://{{Host}}:443", "{{Host}}:8080", "tls://{{Host}}:8443"},
		ReadSize: 1024,
		Inputs:   []*Input{{Data: "test-data"}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	require.Equal(t, []addressKV{
		{address: "{{Host}}:80", tls: false},
		{address: "{{Host}}:443", tls: true},
		{address: "{{Host}}:8080", tls: false},
		{address: "{{Host}}:8443", tls: true},
	}, request.addresses)
}

func TestCompileDoesNotPersistValueIntroducedInteractshMarker(t *testing.T) {
	options := testutils.DefaultOptions

	testutils.Init(options)
	templateID := "testing-network-defer-value-marker"
	request := &Request{
		ID:       templateID,
		Address:  []string{"{{Host}}"},
		ReadSize: 1024,
		Inputs:   []*Input{{Data: "{{callback}}"}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.Variables = variables.Variable{
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
	}
	executerOpts.Variables.Set("callback", "{{interactsh-url}}")

	err := request.Compile(executerOpts)
	require.NoError(t, err)
	require.Equal(t, "{{callback}}", request.Inputs[0].Data)
}

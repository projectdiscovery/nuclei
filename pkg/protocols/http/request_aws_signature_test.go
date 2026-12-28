package http

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

func TestAWSSignatureConcurrentPooledScopesAndSignedContentSHA256(t *testing.T) {
	const (
		accessKey = "AKIAIOSFODNN7EXAMPLE"
		secretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	)

	var (
		totalReqs atomic.Int64
		errMu     sync.Mutex
		errs      []error
	)
	recordErr := func(err error) {
		errMu.Lock()
		errs = append(errs, err)
		errMu.Unlock()
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalReqs.Add(1)

		body, err := io.ReadAll(r.Body)
		if err != nil {
			recordErr(fmt.Errorf("read body: %w", err))
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		sum := sha256.Sum256(body)
		wantHash := hex.EncodeToString(sum[:])

		wantRegion := r.URL.Query().Get("want_region")
		wantService := r.URL.Query().Get("want_service")
		auth := r.Header.Get("Authorization")
		wantScope := fmt.Sprintf("/%s/%s/aws4_request", wantRegion, wantService)
		if !strings.Contains(auth, wantScope) {
			recordErr(fmt.Errorf("authorization %q missing scope %q", auth, wantScope))
		}

		gotHash := r.Header.Get("X-Amz-Content-Sha256")
		if gotHash != wantHash {
			recordErr(fmt.Errorf("X-Amz-Content-Sha256 = %q, want %q", gotHash, wantHash))
		}

		_, signedHeaders, ok := strings.Cut(auth, "SignedHeaders=")
		if !ok {
			recordErr(fmt.Errorf("authorization %q missing SignedHeaders", auth))
		} else {
			signedHeaders, _, _ = strings.Cut(signedHeaders, ",")
			if !strings.Contains(";"+signedHeaders+";", ";x-amz-content-sha256;") {
				recordErr(fmt.Errorf("SignedHeaders %q omits x-amz-content-sha256", signedHeaders))
			}

			signedAt, parseErr := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
			if parseErr != nil {
				recordErr(fmt.Errorf("parse X-Amz-Date: %w", parseErr))
			} else {
				clone := r.Clone(r.Context())
				clone.URL.Scheme, clone.URL.Host = "http", r.Host
				clone.Header = make(http.Header)
				for _, name := range strings.Split(signedHeaders, ";") {
					if name != "host" {
						clone.Header[http.CanonicalHeaderKey(name)] = append([]string(nil), r.Header.Values(name)...)
					}
				}
				creds := aws.Credentials{AccessKeyID: accessKey, SecretAccessKey: secretKey}
				if signErr := v4.NewSigner().SignHTTP(r.Context(), creds, clone, gotHash, wantService, wantRegion, signedAt); signErr != nil {
					recordErr(fmt.Errorf("re-sign request: %w", signErr))
				} else if clone.Header.Get("Authorization") != auth {
					recordErr(fmt.Errorf("signature mismatch for %s/%s: got %q, want %q", wantRegion, wantService, auth, clone.Header.Get("Authorization")))
				}
			}
		}

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	makeReq := func(region, service string) *Request {
		eo := testutils.NewMockExecuterOptions(options, nil)
		t.Cleanup(eo.RateLimiter.Stop)
		r := &Request{
			Signature: SignatureTypeHolder{Value: AWSSignature},
			Raw: []string{
				fmt.Sprintf("POST /?want_region=%s&want_service=%s HTTP/1.1\r\nHost: {{Hostname}}\r\nContent-Type: text/plain\r\n\r\n%s",
					region, service, strings.Repeat("payload-data-", 256)),
			},
		}
		require.NoError(t, r.Compile(eo))
		return r
	}

	reqA := makeReq("us-east-1", "s3")
	reqB := makeReq("eu-west-1", "ec2")

	const workers = 4
	const perWorker = 20
	execErrCh := make(chan error, workers*perWorker)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			req, region, service := reqA, "us-east-1", "s3"
			if id%2 == 1 {
				req, region, service = reqB, "eu-west-1", "ec2"
			}
			for i := 0; i < perWorker; i++ {
				in := contextargs.NewWithInput(context.Background(), server.URL)
				meta := output.InternalEvent{
					"aws-id":     accessKey,
					"aws-secret": secretKey,
					"region":     region,
					"service":    service,
				}
				if err := req.ExecuteWithResults(in, meta, nil, func(*output.InternalWrappedEvent) {}); err != nil {
					execErrCh <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(execErrCh)

	for err := range execErrCh {
		require.NoError(t, err)
	}
	server.Close()
	require.Equal(t, int64(workers*perWorker), totalReqs.Load())
	errMu.Lock()
	gotErrs := append([]error(nil), errs...)
	errMu.Unlock()
	require.Empty(t, gotErrs)
}

func TestAWSSignaturePartialStaticCredentialsDoNotFallback(t *testing.T) {
	const (
		staticID      = "test-static-key-id"
		staticSecret  = "test-static-secret-key"
		ambientID     = "test-ambient-key-id"
		ambientSecret = "test-ambient-secret-key"
		ambientToken  = "test-ambient-session-token"
	)

	tmpDir := t.TempDir()
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ACCESS_KEY_ID", ambientID)
	t.Setenv("AWS_SECRET_ACCESS_KEY", ambientSecret)
	t.Setenv("AWS_SESSION_TOKEN", ambientToken)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(tmpDir, "nonexistent-credentials"))
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(tmpDir, "nonexistent-config"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	var (
		mu       sync.Mutex
		gotAuth  string
		gotToken string
		reqCount int
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqCount++
		gotAuth = r.Header.Get("Authorization")
		gotToken = r.Header.Get("X-Amz-Security-Token")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	eo := testutils.NewMockExecuterOptions(options, nil)
	t.Cleanup(eo.RateLimiter.Stop)

	req := &Request{
		Signature: SignatureTypeHolder{Value: AWSSignature},
		Raw: []string{
			"GET / HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n",
		},
	}
	require.NoError(t, req.Compile(eo))

	resetCapture := func() {
		mu.Lock()
		reqCount = 0
		gotAuth = ""
		gotToken = ""
		mu.Unlock()
	}

	cases := []struct {
		name      string
		meta      output.InternalEvent
		wantErr   bool
		wantKeyID string
	}{
		{
			name:      "both static credentials",
			meta:      output.InternalEvent{"aws-id": staticID, "aws-secret": staticSecret},
			wantKeyID: staticID,
		},
		{
			name:    "only aws-id fails without sending request",
			meta:    output.InternalEvent{"aws-id": staticID},
			wantErr: true,
		},
		{
			name:    "only aws-secret fails without sending request",
			meta:    output.InternalEvent{"aws-secret": staticSecret},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetCapture()
			in := contextargs.NewWithInput(context.Background(), server.URL)
			err := req.ExecuteWithResults(in, tc.meta, nil, func(*output.InternalWrappedEvent) {})

			mu.Lock()
			count, auth, token := reqCount, gotAuth, gotToken
			mu.Unlock()

			if tc.wantErr {
				require.Error(t, err)
				require.Zero(t, count, "request must not be sent when static AWS credentials are incomplete")
				return
			}
			require.NoError(t, err)
			require.Equal(t, 1, count)
			require.Contains(t, auth, "Credential="+tc.wantKeyID+"/")
			require.Empty(t, token)
		})
	}
}

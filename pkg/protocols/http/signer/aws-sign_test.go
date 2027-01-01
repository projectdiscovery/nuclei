package signer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/stretchr/testify/require"
)

func verifySigV4Header(req *http.Request, accessKey, secretKey, region, service, expectedPayloadHash string) error {
	auth := req.Header.Get("Authorization")
	wantScope := fmt.Sprintf("/%s/%s/aws4_request", region, service)
	if !strings.Contains(auth, wantScope) {
		return fmt.Errorf("authorization %q missing expected scope %q", auth, wantScope)
	}

	gotHash := req.Header.Get("X-Amz-Content-Sha256")
	if gotHash != expectedPayloadHash {
		return fmt.Errorf("X-Amz-Content-Sha256 = %q, want %q", gotHash, expectedPayloadHash)
	}

	_, signedHeaders, ok := strings.Cut(auth, "SignedHeaders=")
	if !ok {
		return fmt.Errorf("authorization %q missing SignedHeaders", auth)
	}
	signedHeaders, _, _ = strings.Cut(signedHeaders, ",")
	if !strings.Contains(";"+signedHeaders+";", ";x-amz-content-sha256;") {
		return fmt.Errorf("SignedHeaders %q does not include x-amz-content-sha256", signedHeaders)
	}

	signedAt, err := time.Parse("20060102T150405Z", req.Header.Get("X-Amz-Date"))
	if err != nil {
		return fmt.Errorf("parse X-Amz-Date: %w", err)
	}

	clone := req.Clone(context.Background())
	clone.Header = make(http.Header)
	for _, name := range strings.Split(signedHeaders, ";") {
		if name != "host" {
			clone.Header[http.CanonicalHeaderKey(name)] = append([]string(nil), req.Header.Values(name)...)
		}
	}
	creds := aws.Credentials{AccessKeyID: accessKey, SecretAccessKey: secretKey}
	if err := v4.NewSigner().SignHTTP(context.Background(), creds, clone, gotHash, service, region, signedAt); err != nil {
		return fmt.Errorf("re-sign request: %w", err)
	}
	if clone.Header.Get("Authorization") != auth {
		return fmt.Errorf("signature mismatch: got %q, want %q", auth, clone.Header.Get("Authorization"))
	}
	return nil
}

func TestAWSSignerSignHTTPConcurrentScopesAndContentSHA256(t *testing.T) {
	const (
		accessKey = "AKIAIOSFODNN7EXAMPLE"
		secretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	)

	s, err := NewAwsSigner(&AWSOptions{
		AwsID:          accessKey,
		AwsSecretToken: secretKey,
	})
	require.NoError(t, err)

	targets := []struct {
		region  string
		service string
		body    string
	}{
		{region: "us-east-1", service: "s3", body: strings.Repeat("s3-body-", 256)},
		{region: "eu-west-1", service: "ec2", body: strings.Repeat("ec2-body-", 256)},
		{region: "ap-northeast-1", service: "sts", body: ""},
	}

	const iterations = 40
	errCh := make(chan error, len(targets)*iterations)
	var wg sync.WaitGroup
	for _, tc := range targets {
		wg.Add(1)
		go func(region, service, body string) {
			defer wg.Done()
			sum := sha256.Sum256([]byte(body))
			wantHash := hex.EncodeToString(sum[:])

			ctx := GetCtxWithArgs(map[string]interface{}{
				"region":  region,
				"service": service,
			})
			for i := 0; i < iterations; i++ {
				var req *http.Request
				var reqErr error
				if body == "" {
					req, reqErr = http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
				} else {
					req, reqErr = http.NewRequest(http.MethodPost, "https://example.amazonaws.com/", strings.NewReader(body))
				}
				if reqErr != nil {
					errCh <- reqErr
					return
				}
				if signErr := s.SignHTTP(ctx, req); signErr != nil {
					errCh <- signErr
					return
				}
				if verifyErr := verifySigV4Header(req, accessKey, secretKey, region, service, wantHash); verifyErr != nil {
					errCh <- verifyErr
					return
				}
			}
		}(tc.region, tc.service, tc.body)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		require.NoError(t, err)
	}
}

func TestAWSSignerSignHTTPDoesNotMutateOptions(t *testing.T) {
	const (
		accessKey = "AKIAIOSFODNN7EXAMPLE"
		secretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	)

	opts := &AWSOptions{
		AwsID:          accessKey,
		AwsSecretToken: secretKey,
		Region:         "us-west-2",
		Service:        "sts",
	}
	s, err := NewAwsSigner(opts)
	require.NoError(t, err)

	// Mutating the caller's options after construction must not affect the signer.
	opts.Region = "ap-south-1"
	opts.Service = "iam"

	req1, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	require.NoError(t, err)
	ctx1 := GetCtxWithArgs(map[string]interface{}{"region": "eu-central-1", "service": "s3"})
	require.NoError(t, s.SignHTTP(ctx1, req1))
	require.NoError(t, verifySigV4Header(req1, accessKey, secretKey, "eu-central-1", "s3", defaultEmptyPayloadHash))

	// Caller's options must not have been overwritten by ctx1.
	require.Equal(t, "ap-south-1", opts.Region)
	require.Equal(t, "iam", opts.Service)

	// A subsequent call without context overrides must still use the signer's initial defaults.
	req2, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	require.NoError(t, err)
	require.NoError(t, s.SignHTTP(context.Background(), req2))
	require.NoError(t, verifySigV4Header(req2, accessKey, secretKey, "us-west-2", "sts", defaultEmptyPayloadHash))
}

func TestAWSSignerSignHTTPReplacesNonCanonicalContentSHA256Header(t *testing.T) {
	const (
		accessKey = "AKIAIOSFODNN7EXAMPLE"
		secretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	)

	s, err := NewAwsSigner(&AWSOptions{
		AwsID:          accessKey,
		AwsSecretToken: secretKey,
		Region:         "us-east-1",
		Service:        "s3",
	})
	require.NoError(t, err)

	for _, rawKey := range []string{"X-Amz-Content-SHA256", "x-amz-content-sha256"} {
		t.Run(rawKey, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPut, "https://example.amazonaws.com/bucket/key", strings.NewReader("hello"))
			require.NoError(t, err)
			// Mirror nuclei's raw/template header builder, which inserts non-canonical map keys directly.
			req.Header[rawKey] = []string{"stale-value"}

			require.NoError(t, s.SignHTTP(context.Background(), req))

			var count int
			for k, vals := range req.Header {
				if strings.EqualFold(k, "x-amz-content-sha256") {
					count += len(vals)
				}
			}
			require.Equal(t, 1, count, "expected a single x-amz-content-sha256 header entry")

			sum := sha256.Sum256([]byte("hello"))
			wantHash := hex.EncodeToString(sum[:])
			require.NoError(t, verifySigV4Header(req, accessKey, secretKey, "us-east-1", "s3", wantHash))
		})
	}
}

func TestNewSignerRejectsPartialStaticAWSCredentials(t *testing.T) {
	// Ambient credentials are intentionally present. A partial static
	// credential pair must fail instead of silently using these host values.
	t.Setenv("AWS_ACCESS_KEY_ID", "ambient-test-access-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient-test-secret-key")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	tests := []struct {
		name string
		opts AWSOptions
	}{
		{
			name: "missing access key ID",
			opts: AWSOptions{AwsSecretToken: "static-test-secret"},
		},
		{
			name: "missing secret access key",
			opts: AWSOptions{AwsID: "static-test-access-key"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewSigner(&tt.opts)
			require.Error(t, err)
			require.Nil(t, got)
			require.EqualError(t, err, "aws access key ID and secret access key must be provided together")
		})
	}
}

func TestNewSignerUsesAmbientAWSCredentialsWhenStaticCredentialsAreAbsent(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "ambient-test-access-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient-test-secret-key")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	got, err := NewSigner(&AWSOptions{})
	require.NoError(t, err)
	require.NotNil(t, got)
}

func TestNewSignerPrefersCompleteStaticAWSCredentials(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "ambient-test-access-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient-test-secret-key")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	got, err := NewSigner(&AWSOptions{
		AwsID:          "static-test-access-key",
		AwsSecretToken: "static-test-secret-key",
	})
	require.NoError(t, err)
	require.NotNil(t, got)

	awsSigner, ok := got.(*AWSSigner)
	require.True(t, ok)
	require.Equal(t, "static-test-access-key", awsSigner.creds.AccessKeyID)
}

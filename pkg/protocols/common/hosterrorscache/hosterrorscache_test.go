package hosterrorscache

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/require"
)

const (
	protoType = "http"
)

func TestCacheCheck(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)
	err := errors.New("net/http: timeout awaiting response headers")

	t.Run("increment host error", func(t *testing.T) {
		ctx := newCtxArgs(t.Name())
		for i := 1; i < 3; i++ {
			cache.MarkFailed(protoType, ctx, err)
			got := cache.Check(protoType, ctx)
			require.Falsef(t, got, "got %v in iteration %d", got, i)
		}
	})

	t.Run("flagged", func(t *testing.T) {
		ctx := newCtxArgs(t.Name())
		for i := 1; i <= 3; i++ {
			cache.MarkFailed(protoType, ctx, err)
		}

		got := cache.Check(protoType, ctx)
		require.True(t, got)
	})

	t.Run("mark failed or remove", func(t *testing.T) {
		ctx := newCtxArgs(t.Name())
		cache.MarkFailedOrRemove(protoType, ctx, nil) // nil error should remove the host from cache
		got := cache.Check(protoType, ctx)
		require.False(t, got)
	})
}

func TestCacheCloseReleasesStorageAndIsIdempotent(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)
	cache.MarkFailed(protoType, newCtxArgs(t.Name()), errors.New("timeout"))

	cache.Close()
	require.Nil(t, cache.failedTargets)

	require.NotPanics(t, cache.Close)
}

func TestCacheAllocatesStorageOnlyForTrackedFailure(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)
	t.Cleanup(cache.Close)
	ctx := newCtxArgs(t.Name())

	require.Nil(t, cache.failedTargets)
	require.False(t, cache.Check(protoType, ctx))
	cache.Remove(ctx)
	cache.MarkFailedOrRemove(protoType, ctx, nil)
	cache.MarkFailedOrRemove(protoType, ctx, errors.New("template condition failed"))
	require.Nil(t, cache.failedTargets, "read, success, and template errors must not allocate host storage")

	cache.MarkFailedOrRemove(protoType, ctx, errors.New("net/http: timeout awaiting response headers"))
	require.NotNil(t, cache.failedTargets)
}

func TestCacheCloseBeforeFirstFailureKeepsStorageUnallocated(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)
	cache.Close()

	ctx := newCtxArgs(t.Name())
	require.NotPanics(t, func() {
		cache.MarkFailedOrRemove(protoType, ctx, errors.New("net/http: timeout awaiting response headers"))
		cache.MarkFailedOrRemove(protoType, ctx, nil)
		cache.Remove(ctx)
		require.False(t, cache.Check(protoType, ctx))
	})
	require.Nil(t, cache.failedTargets)
}

func TestCacheCheckTimeout(t *testing.T) {
	// A host that consistently times out (request deadline exceeded) is
	// unresponsive and must be skipped once MaxHostError consecutive timeouts
	// are recorded. Production surfaces these as ErrKindNetworkTemporary.
	cache := New(3, DefaultMaxHostsCount, nil)
	err := errkit.New("context deadline exceeded (Client.Timeout exceeded while awaiting headers)").
		SetKind(errkit.ErrKindNetworkTemporary)

	t.Run("flagged after threshold", func(t *testing.T) {
		ctx := newCtxArgs(t.Name())
		for i := 1; i <= 3; i++ {
			cache.MarkFailed(protoType, ctx, err)
		}
		require.True(t, cache.Check(protoType, ctx), "host with repeated timeouts must be skipped")
	})

	t.Run("reset on success keeps a live host", func(t *testing.T) {
		ctx := newCtxArgs(t.Name())
		cache.MarkFailed(protoType, ctx, err)
		cache.MarkFailed(protoType, ctx, err)
		cache.MarkFailedOrRemove(protoType, ctx, nil) // a successful response resets the host
		require.False(t, cache.Check(protoType, ctx), "a host that responded must not be skipped")
	})
}

func TestCacheCheckRawHTTPTimeout(t *testing.T) {
	// rawhttp/unsafe templates surface read timeouts as a plain-string error
	// ("ReadStatusLine: ... i/o timeout") that errkit cannot classify, so it
	// reaches the regex fallback. A host that produces these on every request
	// must still be skipped.
	cache := New(3, DefaultMaxHostsCount, nil)
	err := errors.New("ReadStatusLine: read tcp 127.0.0.1:60087->127.0.0.1:18080: i/o timeout")

	ctx := newCtxArgs(t.Name())
	for i := 1; i <= 3; i++ {
		cache.MarkFailed(protoType, ctx, err)
	}
	require.True(t, cache.Check(protoType, ctx), "host with repeated rawhttp i/o timeouts must be skipped")
}

func TestMarkSkipsParentContextCancellation(t *testing.T) {
	// A failure that happens because the caller's (parent scan) context was
	// cancelled or hit its deadline is not the host's fault and must not be
	// counted. context.DeadlineExceeded otherwise classifies as a temporary
	// network error and would wrongly accumulate.
	cache := New(3, DefaultMaxHostsCount, nil)
	parent, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := contextargs.NewWithInput(parent, "cancelled-host")
	timeout := errkit.New("context deadline exceeded").SetKind(errkit.ErrKindNetworkTemporary)

	for i := 0; i < 5; i++ {
		cache.MarkFailedOrRemove(protoType, ctx, timeout)
	}
	require.False(t, cache.Check(protoType, ctx), "failures under a cancelled parent context must not mark the host")
}

func TestNonConsecutiveTimeoutsDoNotSkip(t *testing.T) {
	// A live host that times out intermittently but succeeds in between must not
	// be skipped: a success resets the count so only consecutive failures reach
	// the threshold. Guards the property the HTTP path relies on.
	cache := New(3, DefaultMaxHostsCount, nil)
	ctx := newCtxArgs(t.Name())
	timeout := errkit.New("i/o timeout").SetKind(errkit.ErrKindNetworkTemporary)

	cache.MarkFailedOrRemove(protoType, ctx, timeout)
	cache.MarkFailedOrRemove(protoType, ctx, timeout)
	cache.MarkFailedOrRemove(protoType, ctx, nil) // successful response resets the host
	cache.MarkFailedOrRemove(protoType, ctx, timeout)
	require.False(t, cache.Check(protoType, ctx), "a success between timeouts must reset the count")
}

func TestTrackErrors(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, []string{"custom error"})

	for i := 0; i < 100; i++ {
		cache.MarkFailed(protoType, newCtxArgs("custom"), errors.New("got: nested: custom error"))
		got := cache.Check(protoType, newCtxArgs("custom"))
		if i < 2 {
			// till 3 the host is not flagged to skip
			require.False(t, got)
		} else {
			// above 3 it must remain flagged to skip
			require.True(t, got)
		}
	}
	value := cache.Check(protoType, newCtxArgs("custom"))
	require.Equal(t, true, value, "could not get checked value")
}

func TestCacheItemDo(t *testing.T) {
	var (
		count int
		item  cacheItem
	)

	wg := sync.WaitGroup{}
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			item.Do(func() {
				count++
			})
		}()
	}
	wg.Wait()

	// ensures the increment happened only once regardless of the multiple call
	require.Equal(t, count, 1)
}

func TestRemove(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)
	ctx := newCtxArgs(t.Name())
	err := errors.New("net/http: timeout awaiting response headers")

	for i := 0; i < 100; i++ {
		cache.MarkFailed(protoType, ctx, err)
	}

	require.True(t, cache.Check(protoType, ctx))
	cache.Remove(ctx)
	require.False(t, cache.Check(protoType, ctx))
}

func TestCacheMarkFailed(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)

	tests := []struct {
		host     string
		expected int32
	}{
		{"http://example.com:80", 1},
		{"example.com:80", 2},
		// earlier if port is not provided then port was omitted
		// but from now it will default to appropriate http scheme based port with 80 as default
		{"example.com:443", 1},
	}

	for _, test := range tests {
		normalizedCacheValue := cache.GetKeyFromContext(newCtxArgs(test.host), nil)
		cache.MarkFailed(protoType, newCtxArgs(test.host), errors.New("no address found for host"))
		failedTarget, err := cache.failedTargets.Get(normalizedCacheValue)
		require.Nil(t, err)
		require.NotNil(t, failedTarget)

		require.EqualValues(t, test.expected, failedTarget.errors.Load())
	}
}

func TestCacheMarkFailedConcurrent(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)

	tests := []struct {
		host     string
		expected int32
	}{
		{"http://example.com:80", 200},
		{"example.com:80", 200},
		{"example.com:443", 100},
	}

	// the cache is not atomic during items creation, so we pre-create them with counter to zero
	failedTargets := cache.getFailedTargets(true)
	for _, test := range tests {
		normalizedValue := cache.NormalizeCacheValue(test.host)
		newItem := &cacheItem{errors: atomic.Int32{}}
		newItem.errors.Store(0)
		_ = failedTargets.Set(normalizedValue, newItem)
	}

	wg := sync.WaitGroup{}
	for _, test := range tests {
		currentTest := test
		for i := 0; i < 100; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				cache.MarkFailed(protoType, newCtxArgs(currentTest.host), errors.New("net/http: timeout awaiting response headers"))
			}()
		}
	}
	wg.Wait()

	for _, test := range tests {
		require.True(t, cache.Check(protoType, newCtxArgs(test.host)))

		normalizedCacheValue := cache.NormalizeCacheValue(test.host)
		failedTarget, err := cache.failedTargets.Get(normalizedCacheValue)
		require.Nil(t, err)
		require.NotNil(t, failedTarget)

		require.EqualValues(t, test.expected, failedTarget.errors.Load())
	}
}

func TestCacheCheckConcurrent(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)
	ctx := newCtxArgs(t.Name())

	wg := sync.WaitGroup{}
	for i := 1; i <= 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cache.MarkFailed(protoType, ctx, errors.New("no address found for host"))
			if i >= 3 {
				got := cache.Check(protoType, ctx)
				require.True(t, got)
			}
		}()
	}
	wg.Wait()
}

func newCtxArgs(value string) *contextargs.Context {
	ctx := contextargs.NewWithInput(context.TODO(), value)
	return ctx
}

func TestGetKeyFromContextPinnedTarget(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)
	pinned := contextargs.NewWithMetaInput(context.Background(), &contextargs.MetaInput{
		Input:    "https://a.example",
		CustomIP: "192.0.2.10",
	})
	// fastdialer reports the dialed hostname as the error address
	dialErr := errkit.WithAttr(errkit.New("connection refused"), slog.String("address", "a.example:443"))
	require.Equal(t, cache.GetKeyFromContext(pinned, nil), cache.GetKeyFromContext(pinned, dialErr))

	// an error from another host keeps its own address
	otherErr := errkit.WithAttr(errkit.New("connection refused"), slog.String("address", "b.example:443"))
	require.Equal(t, "b.example:443", cache.GetKeyFromContext(pinned, otherErr))

	// an internationalized hostname is reported in its ASCII form
	idn := contextargs.NewWithMetaInput(context.Background(), &contextargs.MetaInput{
		Input:    "https://bücher.example",
		CustomIP: "192.0.2.10",
	})
	idnErr := errkit.WithAttr(errkit.New("connection refused"), slog.String("address", "xn--bcher-kva.example:443"))
	require.Equal(t, "192.0.2.10:443", cache.GetKeyFromContext(idn, idnErr))
}

// A target without a scheme is sent to https, so the transport reports its
// failures at port 443. The http request paths check, mark and reset the host
// through GetCopyIfAddressOutdated for each request URL (#8175).
func TestSchemelessTargetIsKeyedByRequestPort(t *testing.T) {
	t.Parallel()

	target := contextargs.NewWithInput(context.Background(), "127.0.0.1")
	requestInput := func(path string) *contextargs.Context {
		return contextargs.GetCopyIfAddressOutdated(target, "https://127.0.0.1"+path)
	}
	refused := errkit.WithAttr(
		errkit.New("connection refused").SetKind(errkit.ErrKindNetworkPermanent),
		slog.String("address", "127.0.0.1:443"),
	)
	timeout := errkit.WithAttr(
		errkit.New("i/o timeout").SetKind(errkit.ErrKindNetworkTemporary),
		slog.String("address", "127.0.0.1:443"),
	)

	t.Run("permanent error skips the next request", func(t *testing.T) {
		t.Parallel()

		cache := New(30, DefaultMaxHostsCount, nil)
		cache.MarkFailedOrRemove(protoType, requestInput("/n1"), refused)
		require.True(t, cache.Check(protoType, requestInput("/n2")))
	})

	t.Run("temporary errors skip after max host errors", func(t *testing.T) {
		t.Parallel()

		cache := New(3, DefaultMaxHostsCount, nil)

		for i := range 3 {
			require.Falsef(t, cache.Check(protoType, requestInput("/n")), "skipped before error %d", i+1)
			cache.MarkFailedOrRemove(protoType, requestInput("/n"), timeout)
		}

		require.True(t, cache.Check(protoType, requestInput("/n")))
	})

	t.Run("success resets the host", func(t *testing.T) {
		t.Parallel()

		cache := New(3, DefaultMaxHostsCount, nil)
		cache.MarkFailedOrRemove(protoType, requestInput("/n1"), timeout)
		cache.MarkFailedOrRemove(protoType, requestInput("/n2"), timeout)
		cache.MarkFailedOrRemove(protoType, requestInput("/n3"), nil)
		cache.MarkFailedOrRemove(protoType, requestInput("/n4"), timeout)
		// The https form of the target reads the same 443 entry.
		require.False(t, cache.Check(protoType, newCtxArgs("https://127.0.0.1")))
	})
}

func TestGetKeyFromContextURLError(t *testing.T) {
	t.Parallel()

	cache := New(30, DefaultMaxHostsCount, nil)
	target := newCtxArgs("http://127.0.0.1:18422")
	noAddrErr := errkit.New("no address found for host").SetKind(errkit.ErrKindNetworkPermanent)

	tests := []struct {
		name string
		ctx  *contextargs.Context
		err  error
		want string
	}{
		{
			name: "redirect url.Error without address attr keys by redirect host",
			ctx:  target,
			err:  &url.Error{Op: "Get", URL: "http://nx-repro.invalid/login", Err: noAddrErr},
			want: "nx-repro.invalid:80",
		},
		{
			name: "wrapped retryablehttp url.Error keys by redirect host",
			ctx:  target,
			err:  fmt.Errorf("GET http://127.0.0.1:18422/admin giving up after 1 attempts: %w", &url.Error{Op: "Get", URL: "https://nx-repro.invalid/login", Err: noAddrErr}),
			want: "nx-repro.invalid:443",
		},
		{
			name: "explicit port in redirect url.Error",
			ctx:  target,
			err:  &url.Error{Op: "Get", URL: "http://nx-repro.invalid:8080/login", Err: noAddrErr},
			want: "nx-repro.invalid:8080",
		},
		{
			name: "ipv6 redirect url.Error without port",
			ctx:  target,
			err:  &url.Error{Op: "Get", URL: "http://[::1]/login", Err: noAddrErr},
			want: "[::1]:80",
		},
		{
			name: "ipv6 redirect url.Error with port",
			ctx:  target,
			err:  &url.Error{Op: "Get", URL: "https://[::1]:8443/login", Err: noAddrErr},
			want: "[::1]:8443",
		},
		{
			name: "address attr takes precedence over url.Error",
			ctx:  target,
			err: &url.Error{
				Op:  "Get",
				URL: "http://nx-repro.invalid/login",
				Err: errkit.WithAttr(errkit.New("connection refused"), slog.String("address", "127.0.0.1:8888")),
			},
			want: "127.0.0.1:8888",
		},
		{
			name: "relative url.Error falls back to target",
			ctx:  target,
			err:  &url.Error{Op: "Get", URL: "/relative", Err: noAddrErr},
			want: "127.0.0.1:18422",
		},
		{
			name: "non-http url.Error falls back to target",
			ctx:  target,
			err:  &url.Error{Op: "Get", URL: "ftp://other.invalid/file", Err: noAddrErr},
			want: "127.0.0.1:18422",
		},
		{
			name: "pinned target error maps to CustomIP",
			ctx: contextargs.NewWithMetaInput(context.Background(), &contextargs.MetaInput{
				Input:    "https://a.example",
				CustomIP: "192.0.2.10",
			}),
			err:  &url.Error{Op: "Get", URL: "https://a.example/admin", Err: noAddrErr},
			want: "192.0.2.10:443",
		},
		{
			name: "pinned target redirect keeps redirect host",
			ctx: contextargs.NewWithMetaInput(context.Background(), &contextargs.MetaInput{
				Input:    "https://a.example",
				CustomIP: "192.0.2.10",
			}),
			err:  &url.Error{Op: "Get", URL: "http://nx-repro.invalid/login", Err: noAddrErr},
			want: "nx-repro.invalid:80",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, test.want, cache.GetKeyFromContext(test.ctx, test.err))
		})
	}
}

func TestTargetContextForError(t *testing.T) {
	t.Parallel()

	target := newCtxArgs("http://127.0.0.1:18422")
	noAddrErr := errkit.New("no address found for host").SetKind(errkit.ErrKindNetworkPermanent)

	require.Same(t, target, TargetContextForError(target, nil))
	require.Same(t, target, TargetContextForError(target, noAddrErr))
	require.Same(t, target, TargetContextForError(target, &url.Error{Op: "Get", URL: "http://127.0.0.1:18422/ok", Err: noAddrErr}))

	redirectCtx := TargetContextForError(target, &url.Error{Op: "Get", URL: "http://nx-repro.invalid/login", Err: noAddrErr})
	require.NotSame(t, target, redirectCtx)
	require.Equal(t, "nx-repro.invalid:80", redirectCtx.MetaInput.Address())

	pinned := contextargs.NewWithMetaInput(context.Background(), &contextargs.MetaInput{
		Input:    "https://a.example",
		CustomIP: "192.0.2.10",
	})
	require.Same(t, pinned, TargetContextForError(pinned, &url.Error{Op: "Get", URL: "https://a.example/ok", Err: noAddrErr}))

	pinnedRedirect := TargetContextForError(pinned, &url.Error{Op: "Get", URL: "http://nx-repro.invalid/login", Err: noAddrErr})
	require.Empty(t, pinnedRedirect.MetaInput.CustomIP)
	require.Equal(t, "nx-repro.invalid:80", pinnedRedirect.MetaInput.Address())

	pinnedOtherPort := TargetContextForError(pinned, &url.Error{Op: "Get", URL: "http://a.example:8080/login", Err: noAddrErr})
	require.Equal(t, "192.0.2.10", pinnedOtherPort.MetaInput.CustomIP)
	require.Equal(t, "192.0.2.10:8080", pinnedOtherPort.MetaInput.Address())

	// An explicit address attribute takes precedence over url.Error.URL.
	pinnedAddrErr := &url.Error{
		Op:  "Get",
		URL: "http://b.example/login",
		Err: errkit.WithAttr(errkit.New("connection refused"), slog.String("address", "a.example:443")),
	}
	require.Same(t, pinned, TargetContextForError(pinned, pinnedAddrErr))

	otherAddrErr := &url.Error{
		Op:  "Get",
		URL: "http://a.example/login",
		Err: errkit.WithAttr(errkit.New("connection refused"), slog.String("address", "b.example:8443")),
	}
	otherAddrCtx := TargetContextForError(pinned, otherAddrErr)
	require.Empty(t, otherAddrCtx.MetaInput.CustomIP)
	require.Equal(t, "b.example:8443", otherAddrCtx.MetaInput.Address())
}

func TestTargetContextForURL(t *testing.T) {
	t.Parallel()

	target := newCtxArgs("http://127.0.0.1:18422")
	require.Same(t, target, TargetContextForURL(target, ""))
	require.Same(t, target, TargetContextForURL(target, "http://127.0.0.1:18422/ok"))

	redirectCtx := TargetContextForURL(target, "https://b.example/done")
	require.NotSame(t, target, redirectCtx)
	require.Equal(t, "b.example:443", redirectCtx.MetaInput.Address())

	pinned := contextargs.NewWithMetaInput(context.Background(), &contextargs.MetaInput{
		Input:    "https://a.example",
		CustomIP: "192.0.2.10",
	})
	require.Same(t, pinned, TargetContextForURL(pinned, "https://a.example/ok"))

	pinnedOther := TargetContextForURL(pinned, "http://b.example/ok")
	require.Empty(t, pinnedOther.MetaInput.CustomIP)
	require.Equal(t, "b.example:80", pinnedOther.MetaInput.Address())
}

func TestRedirectFailureDoesNotMarkOriginalTarget(t *testing.T) {
	t.Parallel()

	cache := New(30, DefaultMaxHostsCount, nil)
	target := newCtxArgs("http://127.0.0.1:18422")
	redirect := newCtxArgs("http://nx-repro.invalid")

	redirectErr := &url.Error{
		Op:  "Get",
		URL: "http://nx-repro.invalid/login",
		Err: errkit.New("no address found for host").SetKind(errkit.ErrKindNetworkPermanent),
	}

	cache.MarkFailedOrRemove(protoType, TargetContextForError(target, redirectErr), redirectErr)

	require.False(t, cache.Check(protoType, target), "redirect failure must not mark original target unresponsive")
	require.True(t, cache.Check(protoType, redirect), "redirect failure must be keyed to redirect host")
}

func TestNormalizeCacheValueCanonicalizesHostSpelling(t *testing.T) {
	cache := New(30, DefaultMaxHostsCount, nil)

	// A host name is case insensitive and an IPv6 address has several
	// spellings. Each pair below names one endpoint, so both entries have to
	// land in the same bucket: otherwise -mhe needs MaxHostError failures per
	// spelling before the host is skipped.
	pairs := [][2]string{
		{"http://[::1]:8080", "http://[0:0:0:0:0:0:0:1]:8080"},
		{"http://[::1]", "http://[0:0:0:0:0:0:0:1]"},
		{"http://Example.COM:8080", "http://example.com:8080"},
	}
	for _, pair := range pairs {
		require.Equal(t, cache.NormalizeCacheValue(pair[0]), cache.NormalizeCacheValue(pair[1]))
	}

	// the cache value keeps the shape it had for one spelling
	require.Equal(t, "[::1]:8080", cache.NormalizeCacheValue("http://[::1]:8080"))
	require.Equal(t, "example.com:443", cache.NormalizeCacheValue("example.com:443"))
	require.Equal(t, "127.0.0.1:18422", cache.NormalizeCacheValue("127.0.0.1:18422"))
}

func TestCacheCheckCountsBothSpellingsOfOneHost(t *testing.T) {
	cache := New(1, DefaultMaxHostsCount, nil)

	cache.MarkFailedOrRemove(protoType, newCtxArgs("http://[::1]:18099"), errors.New("no address found for host"))

	require.True(t, cache.Check(protoType, newCtxArgs("http://[0:0:0:0:0:0:0:1]:18099")))
}

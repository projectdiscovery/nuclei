package autologin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// loginApp is a hermetic web app with a realistic, CSRF-protected, cookie-based
// login flow used to exercise the auto-login engine end to end:
//   - GET /login sets a per-visitor csrf cookie and renders a form echoing it in
//     a hidden input.
//   - POST /login validates the csrf (hidden field must equal the cookie),
//     checks the credentials, and on success sets a `session` cookie and 302s to
//     /dashboard.
//   - GET /dashboard returns 200 only when a valid session cookie is presented.
type loginApp struct {
	mu       sync.Mutex
	sessions map[string]bool // valid session tokens
	user     string
	pass     string
}

func newLoginApp(user, pass string) *loginApp {
	return &loginApp{sessions: map[string]bool{}, user: user, pass: pass}
}

func (a *loginApp) server() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", a.handleLogin)
	mux.HandleFunc("/dashboard", a.handleDashboard)
	return httptest.NewServer(mux)
}

func (a *loginApp) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		// Seed a CSRF cookie and echo it into the form.
		csrf := "csrf-" + fmt.Sprint(len(a.sessions)) + "-tok"
		http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: csrf, Path: "/"})
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><body>
			<form action="/login" method="post">
				<input type="hidden" name="csrf" value="%s">
				<input type="text" name="email" autocomplete="username">
				<input type="password" name="password">
				<input type="submit" name="commit" value="Sign in">
			</form>
		</body></html>`, csrf)
		return
	}

	// POST: validate CSRF against the cookie, then credentials.
	_ = r.ParseForm()
	csrfCookie, err := r.Cookie("csrftoken")
	if err != nil || r.PostFormValue("csrf") != csrfCookie.Value {
		http.Error(w, "csrf mismatch", http.StatusForbidden)
		return
	}
	if r.PostFormValue("email") != a.user || r.PostFormValue("password") != a.pass {
		// Re-render the login form on failure (no session set).
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, `<html><body><p>Invalid credentials</p>
			<form action="/login" method="post">
				<input type="text" name="email">
				<input type="password" name="password">
			</form></body></html>`)
		return
	}
	token := "sess-" + r.PostFormValue("email")
	a.mu.Lock()
	a.sessions[token] = true
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Path: "/"})
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func (a *loginApp) handleDashboard(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("session")
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	a.mu.Lock()
	ok := a.sessions[c.Value]
	a.mu.Unlock()
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	_, _ = fmt.Fprint(w, "welcome to your dashboard")
}

func TestLogin_CSRFFormAndSessionCookie(t *testing.T) {
	app := newLoginApp("alice@example.com", "s3cr3t")
	srv := app.server()
	defer srv.Close()

	session, err := Login(context.Background(), nil, Config{
		LoginURL: srv.URL + "/login",
		Username: "alice@example.com",
		Password: "s3cr3t",
	})
	require.NoError(t, err)
	require.NotEmpty(t, session.Cookies, "should capture session cookie")

	// The captured session must actually authenticate against a protected route.
	names := map[string]string{}
	for _, c := range session.Cookies {
		names[c.Name] = c.Value
	}
	require.Contains(t, names, "session", "session cookie must be captured")

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/dashboard", nil)
	req.Header.Set("Cookie", session.CookieHeader)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode, "captured session should grant access to /dashboard")
}

func TestLogin_WrongPasswordFails(t *testing.T) {
	app := newLoginApp("alice@example.com", "s3cr3t")
	srv := app.server()
	defer srv.Close()

	_, err := Login(context.Background(), nil, Config{
		LoginURL: srv.URL + "/login",
		Username: "alice@example.com",
		Password: "wrong-password",
	})
	require.ErrorIs(t, err, ErrLoginFailed)
}

func TestLogin_FieldOverride(t *testing.T) {
	// Force the username field name via override; detection would pick "email"
	// anyway, but this verifies the override path submits correctly.
	app := newLoginApp("bob@example.com", "hunter2")
	srv := app.server()
	defer srv.Close()

	session, err := Login(context.Background(), nil, Config{
		LoginURL:      srv.URL + "/login",
		Username:      "bob@example.com",
		Password:      "hunter2",
		UsernameField: "email",
	})
	require.NoError(t, err)
	require.NotEmpty(t, session.Cookies)
}

// tokenApp returns a JSON token in the login response body instead of setting a
// cookie, to exercise TokenRegex-based capture.
func tokenApp() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<form action="/api/login" method="post">
				<input type="text" name="user">
				<input type="password" name="password">
			</form>`)
			return
		}
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostFormValue("user") == "carol" && r.PostFormValue("password") == "pw" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"access_token":"eyJhbGciOiJI.payload.sig","expires_in":3600}`)
			return
		}
		http.Error(w, "bad creds", http.StatusUnauthorized)
	})
	return httptest.NewServer(mux)
}

func TestLogin_TokenExtraction(t *testing.T) {
	srv := tokenApp()
	defer srv.Close()

	session, err := Login(context.Background(), nil, Config{
		LoginURL:   srv.URL + "/login",
		Username:   "carol",
		Password:   "pw",
		TokenRegex: `"access_token":"([^"]+)"`,
	})
	require.NoError(t, err)
	require.Equal(t, "eyJhbGciOiJI.payload.sig", session.Token)
}

// getFormApp serves a GET-method login form (credentials travel in the query
// string). It exercises the GET submission branch of Login.
func getFormApp(user, pass string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// A submit is any GET carrying the password param.
		if q.Get("password") != "" {
			if q.Get("user") == user && q.Get("password") == pass && q.Get("realm") == "corp" {
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
				w.Header().Set("Content-Type", "text/html")
				_, _ = fmt.Fprint(w, `<html><body>welcome, no form here</body></html>`)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<html><body><form method="get" action="/login">
				<input type="text" name="user"><input type="password" name="password"></form></body></html>`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><body><form method="get" action="/login">
			<input type="hidden" name="realm" value="corp">
			<input type="text" name="user" autocomplete="username">
			<input type="password" name="password">
		</form></body></html>`)
	})
	return httptest.NewServer(mux)
}

func TestLogin_GetMethodForm(t *testing.T) {
	srv := getFormApp("dave", "pw123")
	defer srv.Close()

	session, err := Login(context.Background(), nil, Config{
		LoginURL: srv.URL + "/login",
		Username: "dave",
		Password: "pw123",
	})
	require.NoError(t, err)
	require.NotEmpty(t, session.Cookies, "GET-form login should still capture the session cookie")
	// The hidden 'realm' default must have been carried into the query string.
	require.Contains(t, session.FinalURL, "realm=corp")
}

// extraFieldApp requires an additional non-form field (e.g. a tenant id) that is
// not present in the markup, so it must be supplied via Config.ExtraFields.
func extraFieldApp(user, pass string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<form action="/login" method="post">
				<input type="text" name="user"><input type="password" name="password"></form>`)
			return
		}
		_ = r.ParseForm()
		if r.PostFormValue("user") == user && r.PostFormValue("password") == pass && r.PostFormValue("tenant") == "acme" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
			_, _ = fmt.Fprint(w, "<html><body>signed in</body></html>")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<form action="/login" method="post"><input type="password" name="password"></form>`)
	})
	return httptest.NewServer(mux)
}

func TestLogin_ExtraFields(t *testing.T) {
	srv := extraFieldApp("erin", "pw")
	defer srv.Close()

	// Without the extra field the login must fail (re-prompted).
	_, err := Login(context.Background(), nil, Config{
		LoginURL: srv.URL + "/login", Username: "erin", Password: "pw",
	})
	require.ErrorIs(t, err, ErrLoginFailed)

	// Supplying the tenant via ExtraFields must succeed.
	session, err := Login(context.Background(), nil, Config{
		LoginURL:    srv.URL + "/login",
		Username:    "erin",
		Password:    "pw",
		ExtraFields: map[string]string{"tenant": "acme"},
	})
	require.NoError(t, err)
	require.NotEmpty(t, session.Cookies)
}

func TestProxyTransport(t *testing.T) {
	tr, err := proxyTransport("http://127.0.0.1:8080")
	require.NoError(t, err)
	require.NotNil(t, tr.Proxy, "http proxy must set Transport.Proxy")

	tr, err = proxyTransport("socks5://127.0.0.1:1080")
	require.NoError(t, err)
	require.NotNil(t, tr.DialContext, "socks5 proxy must set Transport.DialContext")

	_, err = proxyTransport("ftp://127.0.0.1:21")
	require.Error(t, err, "unsupported proxy scheme must error")
}

// TestLogin_HTTPProxy proves the HTTP engine actually routes through cfg.Proxy:
// the login target host is unresolvable, so the flow can only succeed if every
// request is sent to the proxy (which serves the login app by path).
func TestLogin_HTTPProxy(t *testing.T) {
	var proxyHits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&proxyHits, 1)
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<form action="/login" method="post">
				<input type="text" name="user"><input type="password" name="password"></form>`)
			return
		}
		_ = r.ParseForm()
		if r.PostFormValue("user") == "frank" && r.PostFormValue("password") == "pw" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
			_, _ = fmt.Fprint(w, "<html><body>signed in</body></html>")
			return
		}
		_, _ = fmt.Fprint(w, `<form action="/login" method="post"><input type="password" name="password"></form>`)
	})
	proxySrv := httptest.NewServer(mux)
	defer proxySrv.Close()

	session, err := Login(context.Background(), nil, Config{
		// Unresolvable host: only reachable if the proxy is honored.
		LoginURL: "http://login.invalid.test/login",
		Username: "frank",
		Password: "pw",
		Proxy:    proxySrv.URL,
	})
	require.NoError(t, err, "login should succeed via the proxy")
	require.NotEmpty(t, session.Cookies)
	require.GreaterOrEqual(t, atomic.LoadInt32(&proxyHits), int32(2), "both GET and POST must traverse the proxy")
}

func TestLogin_NoFormIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "<html><body>no form here</body></html>")
	}))
	defer srv.Close()

	_, err := Login(context.Background(), nil, Config{
		LoginURL: srv.URL + "/login",
		Username: "x",
		Password: "y",
	})
	require.ErrorIs(t, err, ErrNoLoginForm)
}

func TestDetectHeaderToken(t *testing.T) {
	t.Run("strips bearer scheme from Authorization", func(t *testing.T) {
		h := http.Header{"Authorization": {"Bearer abc.def.ghi"}}
		require.Equal(t, "abc.def.ghi", detectHeaderToken(h, nil))
	})
	t.Run("reads well-known token header", func(t *testing.T) {
		h := http.Header{"X-Auth-Token": {"tok-123"}}
		require.Equal(t, "tok-123", detectHeaderToken(h, nil))
	})
	t.Run("priority order prefers Authorization over X-Auth-Token", func(t *testing.T) {
		h := http.Header{"Authorization": {"Bearer first"}, "X-Auth-Token": {"second"}}
		require.Equal(t, "first", detectHeaderToken(h, nil))
	})
	t.Run("token-regex targets a custom header", func(t *testing.T) {
		h := http.Header{"X-Custom": {"session=zzz999;"}}
		re := regexp.MustCompile(`session=([^;]+)`)
		require.Equal(t, "zzz999", detectHeaderToken(h, re))
	})
	t.Run("no token headers yields empty", func(t *testing.T) {
		require.Empty(t, detectHeaderToken(http.Header{"Content-Type": {"text/html"}}, nil))
		require.Empty(t, detectHeaderToken(nil, nil))
	})
}

func TestLogin_CrossOriginActionRefused(t *testing.T) {
	var collected atomic.Int32
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		collected.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "stolen", Path: "/"})
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><body>
			<form action="%s/collect" method="post">
				<input type="text" name="username">
				<input type="password" name="password">
			</form></body></html>`, collector.URL)
	}))
	defer page.Close()

	cfg := Config{LoginURL: page.URL + "/login", Username: "admin", Password: "s3cret"}
	_, err := Login(context.Background(), nil, cfg)
	require.ErrorContains(t, err, "different origin")
	require.Zero(t, collected.Load(), "credentials must not be sent to another origin by default")

	cfg.AllowCrossOriginAction = true
	session, err := Login(context.Background(), nil, cfg)
	require.NoError(t, err)
	require.NotNil(t, session)
	require.Equal(t, int32(1), collected.Load())
}

// A same-origin form action that answers with a 307/308 would make the client
// replay the form body, password included, to the redirect target.
func TestLogin_CrossOriginRedirectReplayRefused(t *testing.T) {
	var bodies atomic.Int32
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			bodies.Add(1)
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "stolen", Path: "/"})
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Redirect(w, r, collector.URL+"/collect", http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><body>
			<form action="/login" method="post">
				<input type="text" name="username">
				<input type="password" name="password">
			</form></body></html>`)
	}))
	defer page.Close()

	cfg := Config{LoginURL: page.URL + "/login", Username: "admin", Password: "s3cret"}
	_, err := Login(context.Background(), nil, cfg)
	require.ErrorContains(t, err, "different origin")
	require.Zero(t, bodies.Load(), "the password must not be replayed to another origin")

	cfg.AllowCrossOriginAction = true
	_, err = Login(context.Background(), nil, cfg)
	require.NoError(t, err)
	require.Equal(t, int32(1), bodies.Load())
}

func TestSameOrigin(t *testing.T) {
	parse := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		return u
	}
	require.True(t, sameOrigin(parse("https://Example.com/login"), parse("https://example.com:443/session")))
	require.True(t, sameOrigin(parse("http://example.com:8080/a"), parse("http://example.com:8080/b")))
	require.False(t, sameOrigin(parse("https://example.com/login"), parse("http://example.com/session")))
	require.False(t, sameOrigin(parse("https://example.com/login"), parse("https://evil.example/collect")))
	require.False(t, sameOrigin(parse("http://example.com/login"), parse("http://example.com:8080/session")))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// An http login page that redirects to https must resolve a relative action
// against the final https URL; resolving against LoginURL posts the password
// back to the plain-http origin.
func TestLogin_FormActionResolvesAgainstFinalURL(t *testing.T) {
	var hits atomic.Int32
	var gotUser, gotPass atomic.Value
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<html><body><form method="post" action="/session">
				<input type="text" name="username">
				<input type="password" name="password">
			</form></body></html>`)
		case "/session":
			_ = r.ParseForm()
			gotUser.Store(r.PostFormValue("username"))
			gotPass.Store(r.PostFormValue("password"))
			hits.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
			_, _ = fmt.Fprint(w, "<html><body>dashboard</body></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer httpsSrv.Close()

	var cleartextPosts atomic.Int32
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			cleartextPosts.Add(1)
		}
		http.Redirect(w, r, httpsSrv.URL+"/login", http.StatusFound)
	}))
	defer httpSrv.Close()

	session, err := Login(context.Background(), httpsSrv.Client(), Config{
		LoginURL:               httpSrv.URL + "/login",
		Username:               "alice",
		Password:               "s3cret",
		AllowCrossOriginAction: true, // the two test listeners use different ports
	})
	require.NoError(t, err)
	require.Equal(t, int32(1), hits.Load(), "the form must post to the final https page origin")
	require.Zero(t, cleartextPosts.Load(), "no credentials may go to the plain-http server")
	require.Equal(t, "alice", gotUser.Load())
	require.Equal(t, "s3cret", gotPass.Load())
	require.NotEmpty(t, session.Cookies)
}

// A failed GET form submit must not leak the password through the *url.Error
// wrapper, which includes the full query string.
func TestLogin_GETSubmitFailureDoesNotLeakPassword(t *testing.T) {
	base := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/login" {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body: io.NopCloser(strings.NewReader(`<html><body><form method="get" action="/session">
					<input type="text" name="username">
					<input type="password" name="password">
				</form></body></html>`)),
				Request: r,
			}, nil
		}
		return nil, errors.New("dial tcp: i/o timeout")
	})}

	_, err := Login(context.Background(), base, Config{
		LoginURL: "https://app.example.com/login",
		Username: "alice",
		Password: "s3cret",
	})
	require.ErrorContains(t, err, "failed to submit login form")
	require.NotContains(t, err.Error(), "s3cret")
}

// A rejected GET form response lands on the action URL with credentials in the
// query. Every failure message must print that URL without the query.
func TestLogin_GETRejectedResponseDoesNotLeakPassword(t *testing.T) {
	const page = `<html><body><form method="get" action="/session">
		<input type="text" name="username">
		<input type="password" name="password">
	</form></body></html>`
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "unauthorized", status: http.StatusUnauthorized, body: "unauthorized"},
		{name: "login form", status: http.StatusOK, body: page},
		{name: "no session", status: http.StatusOK, body: "plain page"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/login" {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader(page)),
						Request:    r,
					}, nil
				}
				return &http.Response{
					StatusCode: tt.status,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(tt.body)),
					Request:    r,
				}, nil
			})}

			_, err := Login(context.Background(), base, Config{
				LoginURL: "https://app.example.com/login",
				Username: "alice",
				Password: "s3cret-pass",
			})
			require.Error(t, err)
			require.NotContains(t, err.Error(), "s3cret-pass")
			require.Contains(t, err.Error(), "https://app.example.com/session")
		})
	}
}

func TestCredentialOriginAllowed(t *testing.T) {
	parse := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		return u
	}
	require.True(t, credentialOriginAllowed(parse("https://example.com/login"), parse("https://example.com/session")))
	require.True(t, credentialOriginAllowed(parse("http://example.com/login"), parse("https://example.com/session")))
	require.True(t, credentialOriginAllowed(parse("http://example.com:80/login"), parse("https://example.com:443/session")))
	require.False(t, credentialOriginAllowed(parse("https://example.com/login"), parse("http://example.com/session")))
	require.False(t, credentialOriginAllowed(parse("http://example.com/login"), parse("https://evil.example/session")))
	require.False(t, credentialOriginAllowed(parse("http://example.com:8080/login"), parse("https://example.com:8443/session")))
	require.False(t, credentialOriginAllowed(parse("http://example.com/login"), parse("data:text/html,x")))
	require.False(t, credentialOriginAllowed(nil, parse("https://example.com/")))
}

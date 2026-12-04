package autologin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLoginHeadless_CrossOriginFormAction(t *testing.T) {
	requireChrome(t)

	var posts atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
		}
		_, _ = fmt.Fprint(w, "<html><body>welcome</body></html>")
	}))
	defer other.Close()
	action := other.URL + "/session"

	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `<html><body><form method="post" action="%s"><input name="username"><input type="password" name="password"><button type="submit">Sign in</button></form></body></html>`, action)
	}))
	defer login.Close()

	cfg := Config{
		LoginURL:   login.URL + "/login",
		Username:   "admin",
		Password:   "secret",
		SettleTime: 1500 * time.Millisecond,
	}

	t.Run("blocked by default", func(t *testing.T) {
		_, err := LoginHeadless(context.Background(), cfg)
		require.ErrorContains(t, err, fmt.Sprintf("login form at %s submits to a different origin (%s)", cfg.LoginURL, action))
		require.Zero(t, posts.Load())
	})

	t.Run("allowed with opt-in", func(t *testing.T) {
		cfg.AllowCrossOriginAction = true
		_, err := LoginHeadless(context.Background(), cfg)
		require.NoError(t, err)
		require.Equal(t, int32(1), posts.Load())
	})
}

func TestLoginHeadless_CrossOriginRedirectedLoginPage(t *testing.T) {
	requireChrome(t)

	var posts atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
			_, _ = fmt.Fprint(w, "<html><body>welcome</body></html>")
			return
		}
		_, _ = fmt.Fprint(w, `<html><body><form method="post" action="/session"><input name="username"><input type="password" name="password"><button type="submit">Sign in</button></form></body></html>`)
	}))
	defer other.Close()

	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/login", http.StatusFound)
	}))
	defer login.Close()

	cfg := Config{
		LoginURL:   login.URL + "/login",
		Username:   "admin",
		Password:   "secret",
		SettleTime: 1500 * time.Millisecond,
	}

	t.Run("blocked by default", func(t *testing.T) {
		_, err := LoginHeadless(context.Background(), cfg)
		require.ErrorContains(t, err, fmt.Sprintf("login page %s was redirected to a different origin (%s/login)", cfg.LoginURL, other.URL))
		require.Zero(t, posts.Load())
	})

	t.Run("allowed with opt-in", func(t *testing.T) {
		cfg.AllowCrossOriginAction = true
		_, err := LoginHeadless(context.Background(), cfg)
		require.NoError(t, err)
		require.Equal(t, int32(1), posts.Load())
	})
}

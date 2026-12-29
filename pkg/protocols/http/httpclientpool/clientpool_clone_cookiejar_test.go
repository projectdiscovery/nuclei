package httpclientpool

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sync"
	"testing"
)

// Clone must hand the clone the same jar rather than a second jar over the same
// entries. net/http/cookiejar.Jar keeps its entries in a map behind its own
// mutex, so a value copy of the jar gives the clone a mutex of its own over the
// original's map, and the two then write that map without excluding each other.
func TestCloneSharesTheCookieJarRatherThanCopyingIt(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("could not create a cookie jar: %s", err)
	}
	target, err := url.Parse("https://example.com/")
	if err != nil {
		t.Fatalf("could not parse the target url: %s", err)
	}
	jar.SetCookies(target, []*http.Cookie{{Name: "session", Value: "original"}})

	connection := &ConnectionConfiguration{}
	connection.SetCookieJar(jar)
	configuration := &Configuration{Connection: connection}

	clone := configuration.Clone()
	if clone.Connection.GetCookieJar() == nil {
		t.Fatal("the clone lost the cookie jar")
	}
	if clone.Connection.GetCookieJar() != jar {
		t.Fatal("the clone holds a second cookie jar over the original's entries")
	}

	// The two jars, when they are two, write one map under two mutexes. Under
	// the race detector this reports on the run that has the defect.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			jar.SetCookies(target, []*http.Cookie{{Name: "original", Value: "value"}})
			_ = jar.Cookies(target)
		}
	}()
	go func() {
		defer wg.Done()
		cloneJar := clone.Connection.GetCookieJar()
		for i := 0; i < 500; i++ {
			cloneJar.SetCookies(target, []*http.Cookie{{Name: "clone", Value: "value"}})
			_ = cloneJar.Cookies(target)
		}
	}()
	wg.Wait()
}

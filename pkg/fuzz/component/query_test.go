package component

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestQueryComponent(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com?foo=bar", nil)
	if err != nil {
		t.Fatal(err)
	}

	query := NewQuery()
	_, err = query.Parse(req)
	if err != nil {
		t.Fatal(err)
	}

	var keys []string
	var values []string
	_ = query.Iterate(func(key string, value interface{}) error {
		keys = append(keys, key)
		values = append(values, value.(string))
		return nil
	})

	require.Equal(t, []string{"foo"}, keys, "unexpected keys")
	require.Equal(t, []string{"bar"}, values, "unexpected values")

	err = query.SetValue("foo", "baz")
	if err != nil {
		t.Fatal(err)
	}

	rebuilt, err := query.Rebuild()
	if err != nil {
		t.Fatal(err)
	}

	require.Equal(t, "foo=baz", rebuilt.RawQuery, "unexpected query string")
	require.Equal(t, "https://example.com?foo=baz", rebuilt.String(), "unexpected url")
}

func TestQueryComponentDoesNotMergePrefixParameterNames(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com?foo=a&foobar=b&foobar=c", nil)
	if err != nil {
		t.Fatal(err)
	}

	query := NewQuery()
	_, err = query.Parse(req)
	if err != nil {
		t.Fatal(err)
	}

	rebuilt, err := query.Rebuild()
	if err != nil {
		t.Fatal(err)
	}

	require.Equal(t, "foo=a&foobar=b&foobar=c", rebuilt.RawQuery, "unexpected query string")
	require.Equal(t, "https://example.com?foo=a&foobar=b&foobar=c", rebuilt.String(), "unexpected url")
}

func TestQueryComponentKeepsParametersNamedLikeDuplicateAliases(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com?address=home&address_1=keep", nil)
	require.NoError(t, err)

	query := NewQuery()
	_, err = query.Parse(req)
	require.NoError(t, err)

	var keys []string
	_ = query.Iterate(func(key string, value interface{}) error {
		keys = append(keys, key)
		return nil
	})
	require.Equal(t, []string{"address", "address_1"}, keys, "unexpected keys")

	clone := query.Clone()
	require.NoError(t, clone.SetValue("address_1", "fuzz"))

	rebuilt, err := clone.Rebuild()
	require.NoError(t, err)
	require.Equal(t, "address=home&address_1=fuzz", rebuilt.RawQuery, "unexpected query string")
}

func TestQueryComponentFuzzesDuplicateParameterAlias(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com?foo=a&foo=b&foo_2=c", nil)
	require.NoError(t, err)

	query := NewQuery()
	_, err = query.Parse(req)
	require.NoError(t, err)

	clone := query.Clone()
	require.NoError(t, clone.SetValue("foo_1", "x"))

	rebuilt, err := clone.Rebuild()
	require.NoError(t, err)
	require.Equal(t, "foo=x&foo=b&foo_2=c", rebuilt.RawQuery, "unexpected query string")
}

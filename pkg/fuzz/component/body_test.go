package component

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/httpbody"
	"github.com/projectdiscovery/retryablehttp-go"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

func TestBodyComponent(t *testing.T) {
	req, err := retryablehttp.NewRequest("POST", "https://example.com", strings.NewReader(`{"foo":"bar"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")

	body := New(RequestBodyComponent)
	_, err = body.Parse(req)
	if err != nil {
		t.Fatal(err)
	}

	var keys []string
	var values []string
	_ = body.Iterate(func(key string, value interface{}) error {
		keys = append(keys, key)
		values = append(values, value.(string))
		return nil
	})

	require.Equal(t, []string{"foo"}, keys, "unexpected keys")
	require.Equal(t, []string{"bar"}, values, "unexpected values")

	_ = body.SetValue("foo", "baz")

	rebuilt, err := body.Rebuild()
	if err != nil {
		t.Fatal(err)
	}

	require.IsType(t, &httpbody.Body{}, rebuilt.Body, "rebuilt body must not be copied per read")
	newBody, err := io.ReadAll(rebuilt.Body)
	if err != nil {
		t.Fatal(err)
	}
	require.Equal(t, `{"foo":"baz"}`, string(newBody), "unexpected body")
}

func TestBodyXMLComponent(t *testing.T) {
	var body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><stockCheck><productId>1</productId><storeId>1</storeId></stockCheck>"

	req, err := retryablehttp.NewRequest("POST", "https://example.com", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/xml")

	bodyComponent := New(RequestBodyComponent)
	parsed, err := bodyComponent.Parse(req)
	if err != nil {
		t.Fatal(err)
	}
	require.True(t, parsed, "could not parse body")

	_ = bodyComponent.SetValue("stockCheck~productId~#text", "2'6842")
	rebuilt, err := bodyComponent.Rebuild()
	if err != nil {
		t.Fatal(err)
	}

	newBody, err := io.ReadAll(rebuilt.Body)
	if err != nil {
		t.Fatal(err)
	}
	require.Equal(t, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><stockCheck><productId>2'6842</productId><storeId>1</storeId></stockCheck>", string(newBody), "unexpected body")
}

func TestBodyXMLSOAPPreservesPrefixesOrderAndSkipsXmlns(t *testing.T) {
	soap := `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:api="http://tempuri.org/"><soap:Header><api:Token>abc</api:Token></soap:Header><soap:Body><api:GetItem><api:id>1</api:id><api:name>abc</api:name></api:GetItem></soap:Body></soap:Envelope>`
	req, err := retryablehttp.NewRequest("POST", "https://example.com/Svc.svc", strings.NewReader(soap))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/xml")

	bodyComponent := New(RequestBodyComponent)
	parsed, err := bodyComponent.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	var keys []string
	require.NoError(t, bodyComponent.Iterate(func(key string, _ interface{}) error {
		keys = append(keys, key)
		return nil
	}))
	require.ElementsMatch(t, []string{
		"soap:Envelope~soap:Header~api:Token~#text",
		"soap:Envelope~soap:Body~api:GetItem~api:id~#text",
		"soap:Envelope~soap:Body~api:GetItem~api:name~#text",
	}, keys)

	require.NoError(t, bodyComponent.SetValue("soap:Envelope~soap:Body~api:GetItem~api:name~#text", "abc<![CDATA[FUZZMARK']]>"))
	rebuilt, err := bodyComponent.Rebuild()
	require.NoError(t, err)
	got, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	want := `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:api="http://tempuri.org/"><soap:Header><api:Token>abc</api:Token></soap:Header><soap:Body><api:GetItem><api:id>1</api:id><api:name>abc<![CDATA[FUZZMARK']]></api:name></api:GetItem></soap:Body></soap:Envelope>`
	require.Equal(t, want, string(got))
}

func TestBodyXMLEmptyRootRemainsFuzzable(t *testing.T) {
	req, err := retryablehttp.NewRequest("POST", "https://example.com/xml", strings.NewReader(`<r/>`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/xml")

	bodyComponent := New(RequestBodyComponent)
	parsed, err := bodyComponent.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	var keys []string
	require.NoError(t, bodyComponent.Iterate(func(key string, _ interface{}) error {
		keys = append(keys, key)
		return nil
	}))
	require.Equal(t, []string{"r"}, keys)
}

func TestBodyXMLComponentKeepsPayloadMarkup(t *testing.T) {
	req, err := retryablehttp.NewRequest("POST", "https://example.com", strings.NewReader(`<r id="a&amp;b"><a>1</a><b>x &amp; y</b></r>`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/xml")

	bodyComponent := New(RequestBodyComponent)
	parsed, err := bodyComponent.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	rebuild := func() string {
		t.Helper()
		rebuilt, err := bodyComponent.Rebuild()
		require.NoError(t, err)
		data, err := io.ReadAll(rebuilt.Body)
		require.NoError(t, err)
		return string(data)
	}

	xinclude := `<asd xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></asd>`
	require.NoError(t, bodyComponent.SetValue("r~a~#text", xinclude))
	require.Equal(t, `<r id="a&amp;b"><a>`+xinclude+`</a><b>x &amp; y</b></r>`, rebuild())

	require.NoError(t, bodyComponent.SetValue("r~a~#text", "1"))
	require.NoError(t, bodyComponent.SetValue("r~b~#text", "x & y"))
	require.Equal(t, `<r id="a&amp;b"><a>1</a><b>x &amp; y</b></r>`, rebuild())

	require.NoError(t, bodyComponent.SetValue("r~a~#text", `"><x>&`))
	require.Equal(t, `<r id="a&amp;b"><a>"&gt;&lt;x&gt;&amp;</a><b>x &amp; y</b></r>`, rebuild())

	require.NoError(t, bodyComponent.SetValue("r~a~#text", "a & b"))
	require.Equal(t, `<r id="a&amp;b"><a>a &amp; b</a><b>x &amp; y</b></r>`, rebuild())

	require.NoError(t, bodyComponent.SetValue("r~#attr~id~#text", `a"&b`))
	require.Equal(t, `<r id="a&quot;&amp;b"><a>a &amp; b</a><b>x &amp; y</b></r>`, rebuild())

	require.NoError(t, bodyComponent.SetValue("r~a~#text", `<b/><z/>`))
	require.Equal(t, `<r id="a&quot;&amp;b"><a><b/><z/></a><b>x &amp; y</b></r>`, rebuild())

	require.NoError(t, bodyComponent.SetValue("r~a~#text", `<b/>'`))
	require.Equal(t, `<r id="a&quot;&amp;b"><a><b/>'</a><b>x &amp; y</b></r>`, rebuild())

	escaper, ok := bodyComponent.(ValueEscaper)
	require.True(t, ok)
	require.Equal(t, "x &amp; y", escaper.EscapeValue("r~b~#text", "x & y"))
	require.Equal(t, `a&amp;&quot;b`, escaper.EscapeValue("r~#attr~id~#text", `a&"b`))
}

func TestBodyFormComponent(t *testing.T) {
	formData := urlutil.NewOrderedParams()
	formData.Set("key1", "value1")
	formData.Set("key2", "value2")

	req, err := retryablehttp.NewRequest("POST", "https://example.com", strings.NewReader(formData.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	body := New(RequestBodyComponent)
	_, err = body.Parse(req)
	if err != nil {
		t.Fatal(err)
	}

	var keys []string
	var values []string
	_ = body.Iterate(func(key string, value interface{}) error {
		keys = append(keys, key)
		values = append(values, value.(string))
		return nil
	})

	require.ElementsMatch(t, []string{"key1", "key2"}, keys, "unexpected keys")
	require.ElementsMatch(t, []string{"value1", "value2"}, values, "unexpected values")

	_ = body.SetValue("key1", "updatedValue1")

	rebuilt, err := body.Rebuild()
	if err != nil {
		t.Fatal(err)
	}

	newBody, err := io.ReadAll(rebuilt.Body)
	if err != nil {
		t.Fatal(err)
	}
	require.Equal(t, "key1=updatedValue1&key2=value2", string(newBody), "unexpected body")
}

func TestMultiPartFormComponent(t *testing.T) {
	formData := &bytes.Buffer{}
	writer := multipart.NewWriter(formData)

	// Hypothetical form fields
	_ = writer.WriteField("username", "testuser")
	_ = writer.WriteField("password", "testpass")

	contentType := writer.FormDataContentType()
	_ = writer.Close()

	req, err := retryablehttp.NewRequest("POST", "https://example.com", formData)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)

	body := New(RequestBodyComponent)
	_, err = body.Parse(req)
	if err != nil {
		t.Fatal(err)
	}

	var keys []string
	var values []string
	_ = body.Iterate(func(key string, value interface{}) error {
		keys = append(keys, key)
		values = append(values, value.(string))
		return nil
	})

	require.ElementsMatch(t, []string{"username", "password"}, keys, "unexpected keys")
	require.ElementsMatch(t, []string{"testuser", "testpass"}, values, "unexpected values")

	// Update a value in the form
	_ = body.SetValue("password", "updatedTestPass")

	rebuilt, err := body.Rebuild()
	if err != nil {
		t.Fatal(err)
	}

	newBody, err := io.ReadAll(rebuilt.Body)
	if err != nil {
		t.Fatal(err)
	}

	// Check if the body contains the updated multipart form data
	require.Contains(t, string(newBody), "updatedTestPass", "unexpected body content")
	require.Contains(t, string(newBody), "username", "unexpected body content")
	require.Contains(t, string(newBody), "testuser", "unexpected body content")
}

// each goroutine creates its own multipart body with a unique boundary
// and parses it concurrently. before the fix this would crash with
// "fatal error: concurrent map writes" because all goroutines shared
// the same MultiPartForm singleton.
func TestMultiPartFormConcurrentParse(t *testing.T) {
	const goroutines = 20
	var wg sync.WaitGroup
	wg.Add(goroutines)

	errs := make(chan error, goroutines)

	for i := 0; i < goroutines; i++ {
		go func(id int) {
			defer wg.Done()

			formData := &bytes.Buffer{}
			writer := multipart.NewWriter(formData)
			_ = writer.WriteField("field", fmt.Sprintf("value-%d", id))
			contentType := writer.FormDataContentType()
			_ = writer.Close()

			req, err := retryablehttp.NewRequest("POST", "https://example.com", bytes.NewReader(formData.Bytes()))
			if err != nil {
				errs <- fmt.Errorf("goroutine %d: new request: %w", id, err)
				return
			}
			req.Header.Set("Content-Type", contentType)

			body := NewBody()
			parsed, err := body.Parse(req)
			if err != nil {
				errs <- fmt.Errorf("goroutine %d: parse: %w", id, err)
				return
			}
			if !parsed {
				errs <- fmt.Errorf("goroutine %d: body was not parsed", id)
				return
			}

			_ = body.SetValue("field", fmt.Sprintf("fuzzed-%d", id))

			rebuilt, err := body.Rebuild()
			if err != nil {
				errs <- fmt.Errorf("goroutine %d: rebuild: %w", id, err)
				return
			}

			rebuiltBody, err := io.ReadAll(rebuilt.Body)
			if err != nil {
				errs <- fmt.Errorf("goroutine %d: read rebuilt body: %w", id, err)
				return
			}

			expected := fmt.Sprintf("fuzzed-%d", id)
			if !strings.Contains(string(rebuiltBody), expected) {
				errs <- fmt.Errorf("goroutine %d: rebuilt body missing %q", id, expected)
				return
			}
		}(i)
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Error(err)
	}
}

func TestBodyGraphqlVariablesComponent(t *testing.T) {
	raw := `{
  "query": "mutation ImportPaste($host: String!, $path: String!) { importPaste(host: $host, path: $path) { result } }",
  "variables": {
    "host": "example.com",
    "path": "/robots.txt"
  }
}`
	req, err := retryablehttp.NewRequest("POST", "https://example.com/graphql", strings.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	body := New(RequestBodyComponent)
	parsed, err := body.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	keys := map[string]struct{}{}
	_ = body.Iterate(func(key string, value interface{}) error {
		keys[key] = struct{}{}
		return nil
	})
	require.Contains(t, keys, "host")
	require.Contains(t, keys, "path")
	require.NotContains(t, keys, "query")

	require.NoError(t, body.SetValue("path", "/robots.txt; id"))
	rebuilt, err := body.Rebuild()
	require.NoError(t, err)

	newBody, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Contains(t, string(newBody), `/robots.txt; id`)
	require.Contains(t, string(newBody), `"host":"example.com"`)
	require.Contains(t, string(newBody), "mutation ImportPaste")
}

func TestBodyGraphqlInlineArgsComponent(t *testing.T) {
	raw := `{"query":"query { jobs(jobType: \"front-end\") { id } }"}`
	req, err := retryablehttp.NewRequest("POST", "https://example.com/graphql", strings.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	body := New(RequestBodyComponent)
	parsed, err := body.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	require.NoError(t, body.SetValue("jobType", "canary"))
	rebuilt, err := body.Rebuild()
	require.NoError(t, err)

	newBody, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Contains(t, string(newBody), "canary")
	require.NotContains(t, string(newBody), "front-end")
}

func TestBodyGraphqlNestedVariablesComponent(t *testing.T) {
	raw := `{
  "query": "mutation ($input: ImportInput!) { importPaste(input: $input) { result } }",
  "variables": {
    "input": {
      "host": "example.com",
      "path": "/robots.txt"
    }
  }
}`
	req, err := retryablehttp.NewRequest("POST", "https://example.com/graphql", strings.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	body := New(RequestBodyComponent)
	parsed, err := body.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	require.NoError(t, body.SetValue("input~path", "/etc/passwd"))
	rebuilt, err := body.Rebuild()
	require.NoError(t, err)

	newBody, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Contains(t, string(newBody), `/etc/passwd`)
	require.Contains(t, string(newBody), `"host":"example.com"`)
}

func TestBodyRegularJSONNotForcedToGraphql(t *testing.T) {
	req, err := retryablehttp.NewRequest("POST", "https://example.com", strings.NewReader(`{"foo":"bar"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	body := New(RequestBodyComponent)
	parsed, err := body.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	require.NoError(t, body.SetValue("foo", "baz"))
	rebuilt, err := body.Rebuild()
	require.NoError(t, err)
	newBody, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Equal(t, `{"foo":"baz"}`, string(newBody))
}

func TestBodyComponentKeepsLargeJSONIntegers(t *testing.T) {
	raw := `{"id":9007199254740993,"price":1.10,"snowflake":1795243533176012345,"name":"alice"}`
	req, err := retryablehttp.NewRequest("POST", "https://example.com", strings.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	body := New(RequestBodyComponent)
	parsed, err := body.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	seen := map[string]string{}
	_ = body.Iterate(func(key string, value interface{}) error {
		seen[key] = types.ToString(value)
		return nil
	})
	require.Equal(t, "9007199254740993", seen["id"])
	require.Equal(t, "1.10", seen["price"])
	require.Equal(t, "1795243533176012345", seen["snowflake"])
	require.Equal(t, "alice", seen["name"])

	// Fuzzing an unrelated field leaves untouched numbers exact.
	require.NoError(t, body.SetValue("name", "bob"))
	rebuilt, err := body.Rebuild()
	require.NoError(t, err)
	newBody, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Equal(t, `{"id":9007199254740993,"name":"bob","price":1.10,"snowflake":1795243533176012345}`, string(newBody))

	// Non-numeric fuzz payloads on numeric fields are still rejected, while valid
	// numbers (including large integers and decimals) can be set and restored.
	require.ErrorIs(t, body.SetValue("id", "9007199254740993'"), ErrSetValue)
	require.ErrorIs(t, body.SetValue("price", "01"), ErrSetValue)
	require.NoError(t, body.SetValue("id", "9007199254740994"))
	require.NoError(t, body.SetValue("price", "2.50"))
	rebuilt, err = body.Rebuild()
	require.NoError(t, err)
	newBody, err = io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Equal(t, `{"id":9007199254740994,"name":"bob","price":2.50,"snowflake":1795243533176012345}`, string(newBody))

	require.NoError(t, body.SetValue("price", seen["price"]))
}

func TestBodyComponentKeepsGraphqlVariableNumbers(t *testing.T) {
	raw := `{"query":"mutation ($id: ID!, $price: Float!, $name: String!) { update(id: $id, price: $price, name: $name) { ok } }","variables":{"id":9007199254740993,"price":1.10,"name":"alice"}}`
	req, err := retryablehttp.NewRequest("POST", "https://example.com/graphql", strings.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	body := New(RequestBodyComponent)
	parsed, err := body.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)

	seen := map[string]string{}
	_ = body.Iterate(func(key string, value interface{}) error {
		seen[key] = types.ToString(value)
		return nil
	})
	require.Equal(t, "9007199254740993", seen["id"])
	require.Equal(t, "1.10", seen["price"])

	require.NoError(t, body.SetValue("name", "bob"))
	rebuilt, err := body.Rebuild()
	require.NoError(t, err)
	newBody, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Contains(t, string(newBody), `"id":9007199254740993`)
	require.Contains(t, string(newBody), `"price":1.10`)
	require.Contains(t, string(newBody), `"name":"bob"`)
}

func TestBodyFormComponentKeepsParametersNamedLikeDuplicateAliases(t *testing.T) {
	req, err := retryablehttp.NewRequest("POST", "https://example.com", strings.NewReader("address=home&address_1=keep"))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	body := New(RequestBodyComponent)
	_, err = body.Parse(req)
	require.NoError(t, err)

	clone := body.Clone()
	require.NoError(t, clone.SetValue("address_1", "fuzz"))

	rebuilt, err := clone.Rebuild()
	require.NoError(t, err)
	newBody, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Equal(t, "address=home&address_1=fuzz", string(newBody), "unexpected body")
}

// TestBodyFormContentTypeMatching pins how a body is decided to be form
// encoded. The media type is matched case-insensitively and its parameters are
// not part of it, and a form token that appears only inside another media
// type's parameter does not make the body a form.
func TestBodyFormContentTypeMatching(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		form        bool
	}{
		{name: "lower case form type", contentType: "application/x-www-form-urlencoded", form: true},
		{name: "mixed case form type", contentType: "Application/X-WWW-Form-UrlEncoded", form: true},
		{name: "form type with a charset", contentType: "application/x-www-form-urlencoded; charset=UTF-8", form: true},
		{name: "form token in a text/plain parameter", contentType: "text/plain; note=application/x-www-form-urlencoded", form: false},
		{name: "plain text", contentType: "text/plain", form: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req, err := retryablehttp.NewRequest("POST", "https://example.com", strings.NewReader("a=1&b=2"))
			require.NoError(t, err)
			req.Header.Set("Content-Type", test.contentType)

			body := New(RequestBodyComponent)
			parsed, err := body.Parse(req)
			require.NoError(t, err)
			require.True(t, parsed)

			var keys []string
			require.NoError(t, body.Iterate(func(key string, value interface{}) error {
				keys = append(keys, key)
				return nil
			}))

			if test.form {
				require.ElementsMatch(t, []string{"a", "b"}, keys, "a form body is fuzzed per parameter")
				return
			}
			require.NotContains(t, keys, "a", "a body that is not a form is not split into parameters")
		})
	}
}

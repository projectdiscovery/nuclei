package openapi

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	httpTypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func TestGenerateRequestsWithSecuritySchemes(t *testing.T) {
	for _, test := range []struct {
		name     string
		scheme   string
		variable string
		value    string
		in       string
	}{
		{
			name: "oauth2", scheme: `{"type":"oauth2","flows":{"clientCredentials":{"tokenUrl":"https://example.com/token","scopes":{"read":"Read access"}}}}`,
			variable: "Authorization", value: "Bearer supplied-token", in: "header",
		},
		{
			name: "openIdConnect", scheme: `{"type":"openIdConnect","openIdConnectUrl":"https://example.com/.well-known/openid-configuration"}`,
			variable: "Authorization", value: "Bearer supplied-token", in: "header",
		},
		{
			name: "bearer", scheme: `{"type":"http","scheme":"bearer"}`,
			variable: "Authorization", value: "Bearer supplied-token", in: "header",
		},
		{
			name: "basic", scheme: `{"type":"http","scheme":"basic"}`,
			variable: "Authorization", value: "Basic dXNlcjpwYXNz", in: "header",
		},
		{
			name: "apiKey-header", scheme: `{"type":"apiKey","name":"X-API-Key","in":"header"}`,
			variable: "X-API-Key", value: "supplied-key", in: "header",
		},
		{
			name: "apiKey-query", scheme: `{"type":"apiKey","name":"api_key","in":"query"}`,
			variable: "api_key", value: "supplied-key", in: "query",
		},
		{
			name: "apiKey-cookie", scheme: `{"type":"apiKey","name":"session","in":"cookie"}`,
			variable: "session", value: "supplied-key", in: "cookie",
		},
	} {
		for _, scope := range []string{"global", "operation"} {
			t.Run(test.name+"/"+scope, func(t *testing.T) {
				security := `"security":[{"auth":[]}],`
				if test.name == "oauth2" || test.name == "openIdConnect" {
					security = `"security":[{"auth":["read"]}],`
				}
				globalSecurity, operationSecurity := security, ""
				if scope == "operation" {
					globalSecurity, operationSecurity = "", security
				}
				document := fmt.Sprintf(`{
					"openapi":"3.0.3",
					"info":{"title":"Authentication test","version":"1.0"},
					"servers":[{"url":"https://example.com"}],
					"components":{"securitySchemes":{"auth":%s}},
					%s
					"paths":{"/protected":{"get":{%s"responses":{"200":{"description":"OK"}}}}}
				}`, test.scheme, globalSecurity, operationSecurity)
				parser := New()
				parser.SetOptions(formats.InputFormatOptions{
					RequiredOnly: true,
					Variables:    map[string]interface{}{test.variable: test.value},
				})
				var requests []*http.Request
				err := parser.Parse(strings.NewReader(document), func(rr *httpTypes.RequestResponse) bool {
					req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(rr.Request.Raw)))
					require.NoError(t, err)
					requests = append(requests, req)
					return false
				}, "")
				require.NoError(t, err)
				require.Len(t, requests, 1)
				req := requests[0]
				t.Cleanup(func() { require.NoError(t, req.Body.Close()) })
				require.Equal(t, "/protected", req.URL.Path)
				switch test.in {
				case "header":
					require.Equal(t, test.value, req.Header.Get(test.variable))
				case "query":
					require.Equal(t, test.value, req.URL.Query().Get(test.variable))
				case "cookie":
					cookie, err := req.Cookie(test.variable)
					require.NoError(t, err)
					require.Equal(t, test.value, cookie.Value)
				}
			})
		}
	}
}

func TestGenerateRequestsOAuthOperationOverride(t *testing.T) {
	parser := New()
	parser.SetOptions(formats.InputFormatOptions{
		Variables: map[string]interface{}{
			"Authorization": "Bearer supplied-token",
			"X-API-Key":     "supplied-key",
		},
	})
	document := `{
		"openapi":"3.0.3",
		"info":{"title":"Authentication override test","version":"1.0"},
		"servers":[{"url":"https://example.com"}],
		"components":{"securitySchemes":{
			"oauth":{"type":"oauth2","flows":{"clientCredentials":{"tokenUrl":"https://example.com/token","scopes":{}}}},
			"key":{"type":"apiKey","name":"X-API-Key","in":"header"}
		}},
		"security":[{"oauth":[]}],
		"paths":{
			"/protected":{"get":{"security":[{"key":[]}],"responses":{"200":{"description":"OK"}}}},
			"/public":{"get":{"security":[],"responses":{"200":{"description":"OK"}}}}
		}
	}`
	paths := make(map[string]bool)
	err := parser.Parse(strings.NewReader(document), func(rr *httpTypes.RequestResponse) bool {
		paths[rr.URL.Path] = true
		key, _ := rr.Request.Headers.Get("X-Api-Key")
		if rr.URL.Path == "/protected" {
			require.Equal(t, "supplied-key", key)
		} else {
			require.Empty(t, key)
		}
		auth, _ := rr.Request.Headers.Get("Authorization")
		require.Empty(t, auth)
		return false
	}, "")
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"/protected": true, "/public": true}, paths)
}

func TestGenerateRequestsOAuthRequiresToken(t *testing.T) {
	for _, skipValidation := range []bool{false, true} {
		for _, schemeType := range []string{"oauth2", "openIdConnect"} {
			t.Run(fmt.Sprintf("%s/skip-validation=%t", schemeType, skipValidation), func(t *testing.T) {
				param, err := GenerateParameterFromSecurityScheme(&openapi3.SecuritySchemeRef{
					Value: &openapi3.SecurityScheme{Type: schemeType},
				})
				require.NoError(t, err)
				var missing []string
				err = generateRequestsFromOp(&generateReqOptions{
					method:       http.MethodGet,
					pathURL:      "https://example.com",
					requestPath:  "/protected",
					op:           &openapi3.Operation{},
					opts:         formats.InputFormatOptions{SkipFormatValidation: skipValidation},
					globalParams: openapi3.Parameters{&openapi3.ParameterRef{Value: param}},
					missingParamValueCallback: func(param *openapi3.Parameter, _ *generateReqOptions) {
						missing = append(missing, param.Name)
					},
					callback: func(_ *httpTypes.RequestResponse) bool {
						t.Fatal("must not generate an authenticated request without a token")
						return false
					},
				})
				require.NoError(t, err)
				require.Equal(t, []string{"Authorization"}, missing)
			})
		}
	}
}

func oauthSecurityDocument(paths string) string {
	return fmt.Sprintf(`{
		"openapi":"3.0.3",
		"info":{"title":"Authentication scope test","version":"1.0"},
		"servers":[{"url":"https://example.com"}],
		"components":{"securitySchemes":{
			"oauth":{"type":"oauth2","flows":{"clientCredentials":{"tokenUrl":"https://example.com/token","scopes":{}}}},
			"key":{"type":"apiKey","name":"X-API-Key","in":"header"}
		}},
		"security":[{"oauth":[]}],
		"paths":{%s}
	}`, paths)
}

func TestGenerateRequestsOAuthWithoutGlobalToken(t *testing.T) {
	for _, skipValidation := range []bool{true, false} {
		for _, test := range []struct {
			name  string
			paths string
			want  []string
		}{
			{
				name:  "public-only",
				paths: `"/public":{"get":{"security":[],"responses":{"200":{"description":"OK"}}}}`,
				want:  []string{"/public"},
			},
			{
				name: "mixed-security",
				paths: `
					"/protected":{"get":{"responses":{"200":{"description":"OK"}}}},
					"/public":{"get":{"security":[],"responses":{"200":{"description":"OK"}}}},
					"/key":{"get":{"security":[{"key":[]}],"responses":{"200":{"description":"OK"}}}}
				`,
				want: []string{"/public", "/key"},
			},
		} {
			t.Run(fmt.Sprintf("%s/skip-validation=%t", test.name, skipValidation), func(t *testing.T) {
				parser := New()
				parser.SetOptions(formats.InputFormatOptions{
					SkipFormatValidation: skipValidation,
					Variables:            map[string]interface{}{"X-API-Key": "supplied-key"},
				})
				var paths []string
				err := parser.Parse(strings.NewReader(oauthSecurityDocument(test.paths)), func(rr *httpTypes.RequestResponse) bool {
					paths = append(paths, rr.URL.Path)
					auth, _ := rr.Request.Headers.Get("Authorization")
					require.Empty(t, auth)
					key, _ := rr.Request.Headers.Get("X-Api-Key")
					if rr.URL.Path == "/key" {
						require.Equal(t, "supplied-key", key)
					} else {
						require.Empty(t, key)
					}
					return false
				}, "")
				require.NoError(t, err)
				require.ElementsMatch(t, test.want, paths)
			})
		}
	}
}

func TestGenerateRequestsOAuthMissingTokenCLI(t *testing.T) {
	const helperEnv = "NUCLEI_TEST_OPENAPI_MISSING_TOKEN"
	if os.Getenv(helperEnv) == "1" {
		config.CurrentAppMode = config.AppModeCLI
		document := oauthSecurityDocument(`
			"/protected/{id}":{"get":{
				"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],
				"responses":{"200":{"description":"OK"}}
			}},
			"/public":{"get":{"security":[],"responses":{"200":{"description":"OK"}}}}
		`)
		err := New().Parse(strings.NewReader(document), func(rr *httpTypes.RequestResponse) bool {
			fmt.Println("generated:", rr.URL.Path)
			return false
		}, "")
		require.NoError(t, err)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGenerateRequestsOAuthMissingTokenCLI$")
	cmd.Env = append(os.Environ(), helperEnv+"=1")
	cmd.Dir = t.TempDir()
	output, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	require.Equal(t, 1, exitErr.ExitCode())
	require.Contains(t, string(output), "generated: /public")
	require.NotContains(t, string(output), "generated: /protected")
	parameters, err := os.ReadFile(filepath.Join(cmd.Dir, formats.DefaultVarDumpFileName))
	require.NoError(t, err)
	require.Contains(t, string(parameters), "Authorization=")
	require.Contains(t, string(parameters), "id=")
}

func TestGenerateRequestsCredentials(t *testing.T) {
	for _, auth := range []struct {
		scheme   string
		variable string
	}{
		{scheme: "oauth", variable: "Authorization"},
		{scheme: "key", variable: "X-API-Key"},
	} {
		for _, scope := range []string{"global", "operation"} {
			for _, skipValidation := range []bool{false, true} {
				for _, credential := range []struct {
					name          string
					present       bool
					value         interface{}
					wantProtected bool
				}{
					{name: "absent"},
					{name: "nil", present: true},
					{name: "empty", present: true, value: ""},
					{name: "supplied", present: true, value: "opaque-token", wantProtected: true},
				} {
					t.Run(fmt.Sprintf("%s/%s/%s/skip-validation=%t", auth.scheme, scope, credential.name, skipValidation), func(t *testing.T) {
						document := oauthSecurityDocument(`
							"/protected":{"get":{"responses":{"200":{"description":"OK"}}}},
							"/public":{"get":{"security":[],"responses":{"200":{"description":"OK"}}}}
						`)
						schema, err := openapi3.NewLoader().LoadFromData([]byte(document))
						require.NoError(t, err)
						security := openapi3.SecurityRequirements{{auth.scheme: []string{}}}
						if scope == "global" {
							schema.Security = security
						} else {
							schema.Security = nil
							schema.Paths.Map()["/protected"].Get.Security = &security
						}
						variables := map[string]interface{}{}
						if credential.present {
							variables[auth.variable] = credential.value
						}
						var paths []string
						err = GenerateRequestsFromSchema(schema, formats.InputFormatOptions{
							Variables:            variables,
							SkipFormatValidation: skipValidation,
						}, func(rr *httpTypes.RequestResponse) bool {
							paths = append(paths, rr.URL.Path)
							for _, header := range []string{"Authorization", "X-API-Key"} {
								value, _ := rr.Request.Headers.Get(http.CanonicalHeaderKey(header))
								if rr.URL.Path == "/protected" && header == auth.variable && credential.wantProtected {
									require.Equal(t, credential.value, value)
								} else {
									require.Empty(t, value)
								}
							}
							return false
						})
						require.NoError(t, err)
						wantPaths := []string{"/public"}
						if credential.wantProtected {
							wantPaths = append(wantPaths, "/protected")
						}
						require.ElementsMatch(t, wantPaths, paths)
					})
				}
			}
		}
	}
}

func TestGenerateParameterUnsupportedSecurityScheme(t *testing.T) {
	_, err := GenerateParameterFromSecurityScheme(&openapi3.SecuritySchemeRef{
		Value: &openapi3.SecurityScheme{Type: "mutualTLS"},
	})
	require.ErrorContains(t, err, "unsupported security scheme type (mutualTLS)")
}

func TestGenerateRequestsUsesStableOrder(t *testing.T) {
	document := `{
		"openapi": "3.0.3",
		"info": {"title": "Stable order", "version": "1.0"},
		"servers": [{"url": "https://example.com"}],
		"paths": {
			"/c": {"get": {"responses": {"200": {"description": "OK"}}}, "post": {"responses": {"200": {"description": "OK"}}}},
			"/a": {"post": {"responses": {"200": {"description": "OK"}}}, "get": {"responses": {"200": {"description": "OK"}}}},
			"/b": {"get": {"responses": {"200": {"description": "OK"}}}, "post": {"responses": {"200": {"description": "OK"}}}}
		}
	}`

	schema, err := openapi3.NewLoader().LoadFromData([]byte(document))
	require.NoError(t, err)

	want := []string{"GET /a", "POST /a", "GET /b", "POST /b", "GET /c", "POST /c"}
	for range 20 {
		var got []string
		err = GenerateRequestsFromSchema(schema, formats.InputFormatOptions{}, func(rr *httpTypes.RequestResponse) bool {
			got = append(got, strings.ToUpper(rr.Request.Method)+" "+rr.URL.Path)
			return true
		})
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
}

func TestGenerateRequestsSortsRequestBodyMediaTypes(t *testing.T) {
	document := `{
		"openapi": "3.0.3",
		"info": {"title": "Body order", "version": "1.0"},
		"servers": [{"url": "https://example.com"}],
		"paths": {
			"/body": {
				"post": {
					"requestBody": {
						"content": {
							"text/plain": {"schema": {"type": "string", "example": "hello"}},
							"application/x-www-form-urlencoded": {
								"schema": {
									"type": "object",
									"properties": {
										"alpha": {"type": "string", "example": "one"},
										"zeta": {"type": "string", "example": "two"}
									}
								}
							},
							"application/json": {
								"schema": {
									"type": "object",
									"properties": {"alpha": {"type": "string", "example": "one"}}
								}
							}
						}
					},
					"responses": {"200": {"description": "OK"}}
				}
			}
		}
	}`

	schema, err := openapi3.NewLoader().LoadFromData([]byte(document))
	require.NoError(t, err)

	want := []string{"application/json", "application/x-www-form-urlencoded", "text/plain"}
	for range 20 {
		var got []string
		err = GenerateRequestsFromSchema(schema, formats.InputFormatOptions{}, func(rr *httpTypes.RequestResponse) bool {
			contentType, _ := rr.Request.Headers.Get("Content-Type")
			mediaType, _, _ := strings.Cut(contentType, ";")
			got = append(got, mediaType)
			return true
		})
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
}

func TestGenerateRequestsStableMultipartBody(t *testing.T) {
	document := `{
		"openapi": "3.0.3",
		"info": {"title": "Multipart order", "version": "1.0"},
		"servers": [{"url": "https://example.com"}],
		"paths": {
			"/upload": {
				"post": {
					"requestBody": {
						"content": {
							"multipart/form-data": {
								"schema": {
									"type": "object",
									"properties": {
										"zeta": {"type": "string", "example": "last"},
										"upload": {"type": "string", "format": "binary", "example": "filedata"},
										"alpha": {"type": "string", "example": "first"},
										"middle": {"type": "string", "example": "middle"}
									}
								}
							}
						}
					},
					"responses": {"200": {"description": "OK"}}
				}
			}
		}
	}`

	schema, err := openapi3.NewLoader().LoadFromData([]byte(document))
	require.NoError(t, err)

	wantOrder := []string{`name="alpha"`, `name="middle"`, `name="upload"`, `name="zeta"`}
	var expectedRaw, expectedContentType, expectedBody string
	for iteration := range 20 {
		var got *httpTypes.RequestResponse
		err = GenerateRequestsFromSchema(schema, formats.InputFormatOptions{}, func(rr *httpTypes.RequestResponse) bool {
			got = rr
			return false
		})
		require.NoError(t, err)
		require.NotNil(t, got)

		contentType, _ := got.Request.Headers.Get("Content-Type")
		body := got.Request.Body
		require.Equal(t, "multipart/form-data; boundary="+multipartBoundary, contentType)

		positions := make([]int, len(wantOrder))
		for index, marker := range wantOrder {
			positions[index] = strings.Index(body, marker)
			require.GreaterOrEqual(t, positions[index], 0, "missing part %s", marker)
			if index > 0 {
				require.Less(t, positions[index-1], positions[index], "parts are not in sorted order")
			}
		}

		if iteration == 0 {
			expectedRaw, expectedContentType, expectedBody = got.Request.Raw, contentType, body
			continue
		}
		require.Equal(t, expectedContentType, contentType)
		require.Equal(t, expectedBody, body)
		require.Equal(t, expectedRaw, got.Request.Raw)
	}
}

func TestGenerateRequestsMultipartBoundaryAvoidsContent(t *testing.T) {
	colliding := "first\r\n--" + multipartBoundary + "--\r\nlast"
	document := fmt.Sprintf(`{
		"openapi": "3.0.3",
		"info": {"title": "Multipart collision", "version": "1.0"},
		"servers": [{"url": "https://example.com"}],
		"paths": {
			"/upload": {
				"post": {
					"requestBody": {
						"content": {
							"multipart/form-data": {
								"schema": {
									"type": "object",
									"properties": {
										"alpha": {"type": "string", "example": %q},
										"zeta": {"type": "string", "example": "after"}
									}
								}
							}
						}
					},
					"responses": {"200": {"description": "OK"}}
				}
			}
		}
	}`, colliding)

	schema, err := openapi3.NewLoader().LoadFromData([]byte(document))
	require.NoError(t, err)

	var got *httpTypes.RequestResponse
	err = GenerateRequestsFromSchema(schema, formats.InputFormatOptions{}, func(rr *httpTypes.RequestResponse) bool {
		got = rr
		return false
	})
	require.NoError(t, err)
	require.NotNil(t, got)

	contentType, _ := got.Request.Headers.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(contentType)
	require.NoError(t, err)
	require.Equal(t, "multipart/form-data", mediaType)
	boundary := params["boundary"]
	require.NotEqual(t, multipartBoundary, boundary)

	reader := multipart.NewReader(strings.NewReader(got.Request.Body), boundary)
	parts := make(map[string]string)
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		body, err := io.ReadAll(part)
		require.NoError(t, err)
		parts[part.FormName()] = string(body)
	}
	require.Equal(t, colliding, parts["alpha"])
	require.Equal(t, "after", parts["zeta"])

	var again *httpTypes.RequestResponse
	err = GenerateRequestsFromSchema(schema, formats.InputFormatOptions{}, func(rr *httpTypes.RequestResponse) bool {
		again = rr
		return false
	})
	require.NoError(t, err)
	require.NotNil(t, again)
	require.Equal(t, got.Request.Raw, again.Request.Raw)
}

func TestGenerateRequestsRecordsPathParams(t *testing.T) {
	document := `{
		"openapi": "3.0.3",
		"info": {"title": "Books API", "version": "1.0"},
		"servers": [{"url": "https://example.com/api"}],
		"paths": {
			"/books/v1/{book_title}": {
				"get": {
					"parameters": [
						{
							"name": "book_title",
							"in": "path",
							"required": true,
							"schema": {"type": "string", "example": "bookTitle77"}
						}
					],
					"responses": {"200": {"description": "OK"}}
				},
				"put": {
					"parameters": [
						{
							"name": "book_title",
							"in": "path",
							"required": true,
							"schema": {"type": "string", "example": "bookTitle77"}
						}
					],
					"requestBody": {
						"content": {
							"application/json": {
								"schema": {
									"type": "object",
									"properties": {"pages": {"type": "integer", "example": 120}}
								}
							}
						}
					},
					"responses": {"200": {"description": "OK"}}
				}
			},
			"/users/{user_id}/books/{book_title}": {
				"get": {
					"parameters": [
						{
							"name": "user_id",
							"in": "path",
							"required": true,
							"schema": {"type": "string", "example": "u42"}
						},
						{
							"name": "book_title",
							"in": "path",
							"required": true,
							"schema": {"type": "string", "example": "bookTitle77"}
						}
					],
					"responses": {"200": {"description": "OK"}}
				}
			}
		}
	}`

	parser := New()
	parser.SetOptions(formats.InputFormatOptions{SkipFormatValidation: true})
	byKey := make(map[string]*httpTypes.RequestResponse)
	err := parser.Parse(strings.NewReader(document), func(rr *httpTypes.RequestResponse) bool {
		byKey[rr.Request.Method+" "+rr.URL.Path] = rr
		return false
	}, "")
	require.NoError(t, err)
	require.Len(t, byKey, 3)

	for _, method := range []string{http.MethodGet, http.MethodPut} {
		rr := byKey[method+" /api/books/v1/bookTitle77"]
		require.NotNil(t, rr)
		require.Equal(t, map[string]string{"4": "book_title"}, rr.PathParams)
	}

	multi := byKey[http.MethodGet+" /api/users/u42/books/bookTitle77"]
	require.NotNil(t, multi)
	require.Equal(t, map[string]string{"3": "user_id", "5": "book_title"}, multi.PathParams)
}

func TestExtractPathParamsTracksSubstitutionBoundaries(t *testing.T) {
	// first expands to two segments ("a", "b") and second is empty: neither
	// should mislabel "b" as second.
	require.Empty(t, extractPathParams("/books/{first}/{second}", map[string]string{
		"first":  "a/b",
		"second": "",
	}))

	// first expands to two segments ("a", "b"), so second lands at 1-based index 4.
	require.Equal(t, map[string]string{"4": "second"}, extractPathParams("/books/{first}/{second}", map[string]string{
		"first":  "a/b",
		"second": "bookTitle77",
	}))
}

func TestExtractPathParamsAfterDoubleBraceSegment(t *testing.T) {
	t.Parallel()

	// "{{id}}" is substituted as "{" + value + "}", so id="x/y" gives the
	// segments "{x" and "y}" and next lands at 1-based index 4.
	require.Equal(t, map[string]string{"4": "next"}, extractPathParams("/a/{{id}}/{next}", map[string]string{
		"id":   "x/y",
		"next": "z",
	}))
}

func TestGenerateRequestsOperationParamOverridesPathItemParam(t *testing.T) {
	doc := `{
		"openapi": "3.0.3",
		"info": {"title": "Override test", "version": "1.0"},
		"servers": [{"url": "https://example.com"}],
		"paths": {
			"/items/{first}/{second}": {
				"parameters": [
					{
						"name": "first",
						"in": "path",
						"required": true,
						"schema": {"type": "string", "example": "a/b"}
					},
					{
						"name": "second",
						"in": "path",
						"required": true,
						"schema": {"type": "string", "example": "s1"}
					}
				],
				"get": {
					"parameters": [
						{
							"name": "first",
							"in": "path",
							"required": true,
							"schema": {"type": "string", "example": "single"}
						}
					],
					"responses": {"200": {"description": "OK"}}
				}
			}
		}
	}`

	schema, err := openapi3.NewLoader().LoadFromData([]byte(doc))
	require.NoError(t, err)

	var got *httpTypes.RequestResponse
	err = GenerateRequestsFromSchema(schema, formats.InputFormatOptions{SkipFormatValidation: true}, func(rr *httpTypes.RequestResponse) bool {
		got = rr
		return false
	})
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, "/items/single/s1", got.URL.Path)
	require.Equal(t, map[string]string{"2": "first", "3": "second"}, got.PathParams)
}

func TestGenerateRequestsScalarAfterExplodedObjectQuery(t *testing.T) {
	doc := `{
		"openapi":"3.0.3",
		"info":{"title":"Query order test","version":"1.0"},
		"servers":[{"url":"https://example.com"}],
		"paths":{
			"/items":{
				"get":{
					"parameters":[
						{
							"name":"filter",
							"in":"query",
							"style":"form",
							"explode":true,
							"schema":{
								"type":"object",
								"example":{"page":"1"},
								"properties":{"page":{"type":"string","example":"1"}}
							}
						},
						{
							"name":"page",
							"in":"query",
							"schema":{"type":"string","example":"2"}
						}
					],
					"responses":{"200":{"description":"OK"}}
				}
			}
		}
	}`

	schema, err := openapi3.NewLoader().LoadFromData([]byte(doc))
	require.NoError(t, err)

	var rawQuery string
	err = GenerateRequestsFromSchema(schema, formats.InputFormatOptions{}, func(rr *httpTypes.RequestResponse) bool {
		rawQuery = rr.URL.RawQuery
		return false
	})
	require.NoError(t, err)
	require.Equal(t, "page=1&page=2", rawQuery)
}

// The boundary search records every suffix a part names in one pass, so a value
// that holds many of them still yields the first free one.
func TestMultipartBoundarySkipsEverySuffixAPartNames(t *testing.T) {
	values := map[string]interface{}{
		"alpha": "--" + multipartBoundary + "1\n--" + multipartBoundary + "2",
		"zeta":  "--" + multipartBoundary + "3",
	}

	got := multipartBoundaryFor(values)
	require.Equal(t, multipartBoundary+"4", got)

	// A marker carrying several digits also holds every shorter candidate:
	// "--<boundary>12" contains "--<boundary>1".
	prefixed := map[string]interface{}{
		"alpha": "--" + multipartBoundary + "12",
	}
	gotPrefixed := multipartBoundaryFor(prefixed)
	require.NotContains(t, prefixed["alpha"], "--"+gotPrefixed, "a prefix of the digits still collides")

	for _, value := range values {
		require.NotContains(t, fmt.Sprint(value), "--"+got, "the chosen boundary still occurs in a part")
	}
}

// A run of digits costs a parse per prefix only up to the digits of the largest
// int, so a long run cannot turn the single pass into a quadratic one.
func TestMultipartBoundaryHandlesALongDigitRun(t *testing.T) {
	values := map[string]interface{}{
		"alpha": "--" + multipartBoundary + strings.Repeat("9", 50000),
	}

	got := multipartBoundaryFor(values)
	require.NotContains(t, values["alpha"], "--"+got, "the chosen boundary still occurs in a part")

	// What makes the run cheap is the number of prefixes parsed, and that is
	// what the test pins: a timing check would pass either way, since the parse
	// of a prefix that overflows is cheap and the recorded candidates come out
	// the same.
	require.Equal(t, maxBoundarySuffixDigits, boundarySuffixPrefixes(50000),
		"a long digit run parses no more prefixes than the digits of the largest int")
	require.Equal(t, 3, boundarySuffixPrefixes(3), "a short run parses each of its digits")
	require.Equal(t, 0, boundarySuffixPrefixes(0), "a run of no digits parses nothing")
}

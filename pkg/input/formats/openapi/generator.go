package openapi

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/clbanning/mxj/v2"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	httpTypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/projectdiscovery/utils/generic"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

const (
	globalAuth                 = "globalAuth"
	DEFAULT_HTTP_SCHEME_HEADER = "Authorization"
	// multipartBoundary keeps generated multipart bodies stable across runs.
	multipartBoundary = "nucleiopenapiboundary"
)

// GenerateRequestsFromSchema generates http requests from an OpenAPI 3.0 document object
func GenerateRequestsFromSchema(schema *openapi3.T, opts formats.InputFormatOptions, callback formats.ParseReqRespCallback) error {
	// Null entries in `servers:` are skipped below, so a list of only null
	// entries has no usable server, the same as an empty list.
	if !slices.ContainsFunc(schema.Servers, func(s *openapi3.Server) bool { return s != nil }) {
		return errors.New("no servers found in openapi schema")
	}
	globalParams, globalSecurityErr := selectSecurityParameters(schema, &schema.Security, opts.Variables)

	missingVarMap := make(map[string]struct{})
	optionalVarMap := make(map[string]struct{})
	missingParamValueCallback := func(param *openapi3.Parameter, opts *generateReqOptions) {
		if !param.Required {
			optionalVarMap[param.Name] = struct{}{}
			return
		}
		missingVarMap[param.Name] = struct{}{}
	}

	usableServers := 0
	for _, serverURL := range schema.Servers {
		// A null entry in the `servers:` list decodes to a nil *Server, so skip
		// it rather than dereferencing it.
		if serverURL == nil {
			continue
		}
		pathURL := serverURLWithDefaults(serverURL)
		// Split the server URL into baseURL and serverPath
		u, err := url.Parse(pathURL)
		if err != nil {
			return errors.Wrap(err, "could not parse server url")
		}
		// OAS allows a relative server URL such as "/v1", which only resolves
		// against the location the document is served from. A document read from
		// a file has no such location, so every request built from it would carry
		// no host: skip that server and say so, instead of generating nothing and
		// reporting success.
		if u.Scheme == "" || u.Host == "" {
			gologger.Warning().Msgf("openapi: skipping server %q: it is relative and names no host to send requests to\n", pathURL)
			continue
		}
		usableServers++
		baseURL := fmt.Sprintf("%s://%s", u.Scheme, u.Host)
		// A trailing slash, as in "https://host/", would double the slash in front of every path.
		serverPath := strings.TrimSuffix(u.Path, "/")

		paths := schema.Paths.Map()
		for _, path := range slices.Sorted(maps.Keys(paths)) {
			v := paths[path]
			// a path item can have parameters
			ops := v.Operations()
			// Exactly one slash joins the server path and the operation path,
			// whether or not the path key has a leading slash.
			requestPath := serverPath + "/" + strings.TrimPrefix(path, "/")
			for _, method := range slices.Sorted(maps.Keys(ops)) {
				ov := ops[method]
				// An override need not use an unsupported global security scheme.
				if ov.Security == nil && globalSecurityErr != nil {
					return globalSecurityErr
				}
				if err := generateRequestsFromOp(&generateReqOptions{
					requiredOnly:              opts.RequiredOnly,
					method:                    method,
					pathURL:                   baseURL,
					requestPath:               requestPath,
					op:                        ov,
					schema:                    schema,
					globalParams:              globalParams,
					reqParams:                 v.Parameters,
					opts:                      opts,
					callback:                  callback,
					missingParamValueCallback: missingParamValueCallback,
				}); err != nil {
					gologger.Warning().Msgf("Could not generate requests from op: %s\n", err)
				}
			}
		}
	}

	if usableServers == 0 {
		// A document whose only servers are relative names no host at all, which
		// is the same dead end as a document without servers.
		return errors.New("no servers with a host found in openapi schema")
	}

	if len(missingVarMap) > 0 && !opts.SkipFormatValidation {
		gologger.Error().Msgf("openapi: Found %d missing parameters, use -skip-format-validation flag to skip requests or update missing parameters generated in %s file,you can also specify these vars using -var flag in (key=value) format\n", len(missingVarMap), formats.DefaultVarDumpFileName)
		gologger.Verbose().Msgf("openapi: missing params: %+v", mapsutil.GetSortedKeys(missingVarMap))
		if config.CurrentAppMode == config.AppModeCLI {
			// generate var dump file
			vars := &formats.OpenAPIParamsCfgFile{}
			for k := range missingVarMap {
				vars.Var = append(vars.Var, k+"=")
			}
			vars.OptionalVars = mapsutil.GetSortedKeys(optionalVarMap)
			if err := formats.WriteOpenAPIVarDumpFile(vars); err != nil {
				gologger.Error().Msgf("openapi: could not write params file: %s\n", err)
			}
			// exit with status code 1
			os.Exit(1)
		}
	}

	return nil
}

// parameterValueString renders a parameter value as text. A list becomes its
// items joined by sep rather than Go's bracketed slice form.
func parameterValueString(value interface{}, sep string) string {
	items, ok := value.([]interface{})
	if !ok {
		return types.ToString(value)
	}
	parts := make([]string, 0, len(items))
	for _, item := range items {
		parts = append(parts, types.ToString(item))
	}
	return strings.Join(parts, sep)
}

// parameterStyle returns the style a parameter is serialized with. OAS 3.0.3
// defaults a header or path parameter to simple and everything else to form.
func parameterStyle(value *openapi3.Parameter) string {
	if value.Style != "" {
		return value.Style
	}
	switch value.In {
	case "header", "path":
		return openapi3.SerializationSimple
	}
	return openapi3.SerializationForm
}

// explodeObjectParameter reports whether an object parameter sends its
// properties as key=value pairs. OAS 3.0.3 defaults explode to true for the
// form style and false for simple.
func explodeObjectParameter(value *openapi3.Parameter) bool {
	if value.Explode != nil {
		return *value.Explode
	}
	return parameterStyle(value) == openapi3.SerializationForm
}

// objectPropertyKeys returns the object's property names in sorted order so the
// generated request is stable.
func objectPropertyKeys(object map[string]interface{}) []string {
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// objectParameterValue renders an object parameter as text for the header and
// path locations, where the only styles are simple and form: exploded it is
// key=value,key=value, and plain it is key,value,key,value.
func objectParameterValue(value *openapi3.Parameter, object map[string]interface{}) string {
	exploded := explodeObjectParameter(value)
	parts := make([]string, 0, len(object)*2)
	for _, key := range objectPropertyKeys(object) {
		if exploded {
			parts = append(parts, key+"="+types.ToString(object[key]))
			continue
		}
		parts = append(parts, key, types.ToString(object[key]))
	}
	return strings.Join(parts, ",")
}

// objectCookies returns the cookies an object parameter sends. Form is the only
// style a cookie parameter can use, and it is exploded by default, which puts
// every property in its own cookie. A plain object stays in one cookie.
func objectCookies(value *openapi3.Parameter, object map[string]interface{}) []*http.Cookie {
	if !explodeObjectParameter(value) {
		return []*http.Cookie{{Name: value.Name, Value: objectCookieValue(object)}}
	}
	keys := objectPropertyKeys(object)
	cookies := make([]*http.Cookie, 0, len(keys))
	for _, key := range keys {
		// net/http sanitizes a cookie, dropping a name separator or a value byte
		// it cannot send, so the form style is applied here: both the name and
		// the value are form-encoded and come back unchanged on the wire.
		cookies = append(cookies, &http.Cookie{Name: url.QueryEscape(key), Value: url.QueryEscape(types.ToString(object[key]))})
	}
	return cookies
}

// objectCookieValue renders a plain object as the value of its single cookie,
// form-encoding the properties so a separator or a non-ASCII byte survives the
// sanitizing net/http applies to a cookie value.
func objectCookieValue(object map[string]interface{}) string {
	parts := make([]string, 0, len(object)*2)
	for _, key := range objectPropertyKeys(object) {
		parts = append(parts, url.QueryEscape(key), url.QueryEscape(types.ToString(object[key])))
	}
	return strings.Join(parts, ",")
}

// overrideParameters returns the path-item parameters with the operation's
// parameters applied over them. OAS 3.0.3 lets an operation define a parameter
// that a path item already defines, and the operation's definition replaces it
// by name and location; both would otherwise be serialized into the request.
func overrideParameters(pathParams, opParams openapi3.Parameters) openapi3.Parameters {
	overridden := make(map[string]struct{}, len(opParams))
	for _, parameter := range opParams {
		if parameter != nil && parameter.Value != nil {
			overridden[parameter.Value.In+"\x00"+parameter.Value.Name] = struct{}{}
		}
	}

	out := make(openapi3.Parameters, 0, len(pathParams)+len(opParams))
	for _, parameter := range pathParams {
		if parameter != nil && parameter.Value != nil {
			if _, replaced := overridden[parameter.Value.In+"\x00"+parameter.Value.Name]; replaced {
				continue
			}
		}
		out = append(out, parameter)
	}
	return append(out, opParams...)
}

// explodeParameter reports whether an array is sent as repeated keys. Under
// OAS 3.0.3 explode defaults to true only for the form style.
func explodeParameter(value *openapi3.Parameter) bool {
	if value.Explode != nil {
		return *value.Explode
	}
	return value.Style == "" || value.Style == openapi3.SerializationForm
}

// arraySeparator picks the join separator for a non-exploded query array.
func arraySeparator(style string) string {
	switch style {
	case openapi3.SerializationSpaceDelimited:
		return " "
	case openapi3.SerializationPipeDelimited:
		return "|"
	}
	return ","
}

// objectQueryValues returns the query pairs an object parameter sends, ordered
// by property name so the generated request is stable.
func objectQueryValues(value *openapi3.Parameter, object map[string]interface{}) [][2]string {
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	pairs := make([][2]string, 0, len(keys))
	switch {
	case value.Style == openapi3.SerializationDeepObject:
		for _, key := range keys {
			pairs = append(pairs, [2]string{value.Name + "[" + key + "]", types.ToString(object[key])})
		}
		return pairs
	case explodeParameter(value):
		for _, key := range keys {
			pairs = append(pairs, [2]string{key, types.ToString(object[key])})
		}
		return pairs
	}
	parts := make([]string, 0, len(keys)*2)
	for _, key := range keys {
		parts = append(parts, key, types.ToString(object[key]))
	}
	return [][2]string{{value.Name, strings.Join(parts, ",")}}
}

// serverURLWithDefaults replaces the {variable} placeholders of a server URL
// with the default value declared for each variable. Variables with no default are left as they are.
func serverURLWithDefaults(server *openapi3.Server) string {
	serverURL := server.URL
	for name, variable := range server.Variables {
		// A variable without a default keeps its placeholder, so the URL
		// still fails to parse and the user gets an error, not requests to
		// an empty host.
		if variable == nil || variable.Default == "" {
			continue
		}
		serverURL = strings.ReplaceAll(serverURL, "{"+name+"}", variable.Default)
	}
	return serverURL
}

type generateReqOptions struct {
	// requiredOnly specifies whether to generate only required fields
	requiredOnly bool
	// method is the http method to use
	method string
	// pathURL is the base url to use
	pathURL string
	// requestPath is the path to use
	requestPath string
	// schema is the openapi schema to use
	schema *openapi3.T
	// op is the operation to use
	op *openapi3.Operation
	// post request generation callback
	callback formats.ParseReqRespCallback

	// Selected global authentication parameters, used only without an override.
	globalParams openapi3.Parameters
	// requestparams map
	reqParams openapi3.Parameters
	// global var map
	opts formats.InputFormatOptions
	// missingVar Callback
	missingParamValueCallback func(param *openapi3.Parameter, opts *generateReqOptions)
}

// generateRequestsFromOp generates requests from an operation and some other data
// about an OpenAPI Schema Path and Method object.
//
// It also accepts an optional requiredOnly flag which if specified, only returns the fields
// of the structure that are required. If false, all fields are returned.
func generateRequestsFromOp(opts *generateReqOptions) error {
	req, err := http.NewRequest(opts.method, opts.pathURL+opts.requestPath, nil)
	if err != nil {
		return errors.Wrap(err, "could not make request")
	}

	reqParams := opts.reqParams
	if reqParams == nil {
		reqParams = openapi3.NewParameters()
	}
	// An operation parameter replaces a path-item parameter with the same name
	// and location, so each pair is serialized once, from the operation's side.
	reqParams = overrideParameters(reqParams, opts.op.Parameters)
	// Select one complete requirement for this operation before adding its
	// authentication parameters. Operation security overrides global security.
	authParams := opts.globalParams
	if opts.op.Security != nil {
		authParams, err = selectSecurityParameters(opts.schema, opts.op.Security, opts.opts.Variables)
		if err != nil {
			return err
		}
	}
	reqParams = append(reqParams, authParams...)
	authParameters := make(map[*openapi3.Parameter]struct{}, len(authParams))
	for _, parameter := range authParams {
		authParameters[parameter.Value] = struct{}{}
	}

	// Collect missing credentials before ordinary parameter validation can return
	// early. Still validate ordinary parameters so their diagnostics are retained.
	missingAuth := false
	for _, parameter := range authParams {
		value := parameter.Value
		if types.ToString(opts.opts.Variables[value.Name]) != "" {
			continue
		}
		missingAuth = true
		if opts.missingParamValueCallback != nil {
			opts.missingParamValueCallback(value, opts)
		}
	}

	query := url.Values{}
	templatePath := opts.requestPath
	substitutedPathParams := make(map[string]string)
	for _, parameter := range reqParams {
		value := parameter.Value

		if _, isAuth := authParameters[value]; missingAuth && isAuth {
			continue
		}
		if value.Schema == nil || value.Schema.Value == nil {
			continue
		}

		// paramValue or default value to use
		var paramValue interface{}

		// accept override from global variables
		if val, ok := opts.opts.Variables[value.Name]; ok {
			paramValue = val
		} else if value.Schema.Value.Default != nil {
			paramValue = value.Schema.Value.Default
		} else if value.Schema.Value.Example != nil {
			paramValue = value.Schema.Value.Example
		} else if len(value.Schema.Value.Enum) > 0 {
			paramValue = value.Schema.Value.Enum[0]
		} else {
			if !opts.opts.SkipFormatValidation {
				if opts.missingParamValueCallback != nil {
					opts.missingParamValueCallback(value, opts)
				}
				// skip request if param in path else skip this param only
				if value.Required {
					// gologger.Verbose().Msgf("skipping request [%s] %s due to missing value (%v)\n", opts.method, opts.requestPath, value.Name)
					return nil
				} else {
					// if it is in path then remove it from path
					opts.requestPath = strings.ReplaceAll(opts.requestPath, fmt.Sprintf("{%s}", value.Name), "")
					templatePath = strings.ReplaceAll(templatePath, fmt.Sprintf("{%s}", value.Name), "")
					if !opts.opts.RequiredOnly {
						gologger.Verbose().Msgf("openapi: skipping optional param (%s) in (%v) in request [%s] %s due to missing value (%v)\n", value.Name, value.In, opts.method, opts.requestPath, value.Name)
					}
					continue
				}
			}
			exampleX, err := generateExampleFromSchema(value.Schema.Value)
			if err != nil {
				// when failed to generate example
				// skip request if param in path else skip this param only
				if value.Required {
					gologger.Verbose().Msgf("openapi: skipping request [%s] %s due to missing value (%v)\n", opts.method, opts.requestPath, value.Name)
					return nil
				} else {
					// if it is in path then remove it from path
					opts.requestPath = strings.ReplaceAll(opts.requestPath, fmt.Sprintf("{%s}", value.Name), "")
					templatePath = strings.ReplaceAll(templatePath, fmt.Sprintf("{%s}", value.Name), "")
					if !opts.opts.RequiredOnly {
						gologger.Verbose().Msgf("openapi: skipping optional param (%s) in (%v) in request [%s] %s due to missing value (%v)\n", value.Name, value.In, opts.method, opts.requestPath, value.Name)
					}
					continue
				}
			}
			paramValue = exampleX
		}
		if opts.requiredOnly && !value.Required {
			// remove them from path if any
			opts.requestPath = strings.ReplaceAll(opts.requestPath, fmt.Sprintf("{%s}", value.Name), "")
			templatePath = strings.ReplaceAll(templatePath, fmt.Sprintf("{%s}", value.Name), "")
			continue // Skip this parameter if it is not required and we want only required ones
		}

		switch value.In {
		case "query":
			// An object is sent as its own keys, by style: deepObject uses
			// name[key]=value, form repeats key=value when exploded and joins
			// them into name=key,value when not.
			if object, ok := paramValue.(map[string]interface{}); ok {
				// Each parameter is serialized once, so an emitted key is left
				// alone: it can belong to another parameter that happens to use
				// the same name as one of this object's properties.
				for _, pair := range objectQueryValues(value, object) {
					query.Add(pair[0], pair[1])
				}
			} else if items, ok := paramValue.([]interface{}); ok && explodeParameter(value) {
				for _, item := range items {
					query.Add(value.Name, types.ToString(item))
				}
			} else {
				query.Add(value.Name, parameterValueString(paramValue, arraySeparator(value.Style)))
			}
		case "header":
			// An object is sent by style: key=value pairs when exploded and
			// key,value pairs otherwise.
			if object, ok := paramValue.(map[string]interface{}); ok {
				req.Header.Set(value.Name, objectParameterValue(value, object))
			} else {
				req.Header.Set(value.Name, parameterValueString(paramValue, ","))
			}
		case "path":
			pathValue := parameterValueString(paramValue, ",")
			if object, ok := paramValue.(map[string]interface{}); ok {
				pathValue = objectParameterValue(value, object)
			}
			opts.requestPath = strings.ReplaceAll(opts.requestPath, "{"+value.Name+"}", pathValue)
			substitutedPathParams[value.Name] = pathValue
		case "cookie":
			if object, ok := paramValue.(map[string]interface{}); ok {
				for _, cookie := range objectCookies(value, object) {
					req.AddCookie(cookie)
				}
			} else {
				req.AddCookie(&http.Cookie{Name: value.Name, Value: parameterValueString(paramValue, ",")})
			}
		}
	}
	if missingAuth {
		return nil
	}
	req.URL.RawQuery = query.Encode()
	req.URL.Path = opts.requestPath
	pathParams := extractPathParams(templatePath, substitutedPathParams)

	if opts.op.RequestBody != nil {
		bodyContent := opts.op.RequestBody.Value.Content
		for _, content := range slices.Sorted(maps.Keys(bodyContent)) {
			value := bodyContent[content]
			// A null media-type entry (e.g. `content: {application/json: }`)
			// decodes to a nil *MediaType, so skip it before dereferencing.
			if value == nil {
				continue
			}
			cloned := req.Clone(req.Context())

			var val interface{}

			if value.Schema == nil || value.Schema.Value == nil {
				val, _ = generateExampleFromSchema(generateEmptySchemaValue(content))
			} else {
				var err error

				val, err = generateExampleFromSchema(value.Schema.Value)
				if err != nil {
					continue
				}
			}

			// var body string
			switch content {
			case "application/json":
				if marshalled, err := json.Marshal(val); err == nil {
					// body = string(marshalled)
					cloned.Body = io.NopCloser(bytes.NewReader(marshalled))
					cloned.ContentLength = int64(len(marshalled))
					cloned.Header.Set("Content-Type", "application/json")
				}
			case "application/xml":
				var marshalled []byte
				var err error
				switch v := val.(type) {
				case map[string]interface{}:
					marshalled, err = mxj.Map(v).Xml()
				case string:
					marshalled = []byte(v)
				default:
					err = errors.Errorf("unsupported xml example type %T", val)
				}

				if err == nil {
					// body = string(marshalled)
					cloned.Body = io.NopCloser(bytes.NewReader(marshalled))
					cloned.ContentLength = int64(len(marshalled))
					cloned.Header.Set("Content-Type", "application/xml")
				} else {
					gologger.Warning().Msgf("openapi: could not encode xml")
					continue
				}
			case "application/x-www-form-urlencoded":
				if values, ok := val.(map[string]interface{}); ok {
					cloned.Form = url.Values{}
					for k, v := range values {
						for _, item := range formFieldValuesForEncoding(v, mediaEncoding(value, k)) {
							cloned.Form.Add(k, item)
						}
					}
					encoded := cloned.Form.Encode()
					cloned.ContentLength = int64(len(encoded))
					// body = encoded
					cloned.Body = io.NopCloser(strings.NewReader(encoded))
					cloned.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
			case "multipart/form-data":
				if values, ok := val.(map[string]interface{}); ok {
					buffer := &bytes.Buffer{}
					multipartWriter := multipart.NewWriter(buffer)
					_ = multipartWriter.SetBoundary(multipartBoundaryFor(values))
					for _, k := range objectPropertyKeys(values) {
						v := values[k]
						// This is a file if format is binary, otherwise field
						if property, ok := value.Schema.Value.Properties[k]; ok && property.Value.Format == "binary" {
							for _, item := range formFieldValues(v) {
								if writer, err := multipartWriter.CreateFormFile(k, k); err == nil {
									_, _ = writer.Write([]byte(item))
								}
							}
						} else {
							// OAS 3.0.3 ignores style and explode when the media type is not
							// application/x-www-form-urlencoded, so a part is written per item
							// there; 3.1 lets a document set them for multipart, and then they
							// are honored.
							items := formFieldValues(v)
							if openapi31(opts.schema) {
								items = formFieldValuesForEncoding(v, mediaEncoding(value, k))
							}
							for _, item := range items {
								_ = multipartWriter.WriteField(k, item)
							}
						}
					}
					_ = multipartWriter.Close()
					// body = buffer.String()
					cloned.Body = io.NopCloser(buffer)
					cloned.ContentLength = int64(len(buffer.Bytes()))
					cloned.Header.Set("Content-Type", multipartWriter.FormDataContentType())
				}
			case "text/plain":
				str := types.ToString(val)
				// body = str
				cloned.Body = io.NopCloser(strings.NewReader(str))
				cloned.ContentLength = int64(len(str))
				cloned.Header.Set("Content-Type", "text/plain")
			case "application/octet-stream":
				str := types.ToString(val)
				if str == "" {
					// use two strings
					str = "string1\nstring2"
				}
				if value.Schema != nil && generic.EqualsAny(value.Schema.Value.Format, "binary", "byte") {
					cloned.Body = io.NopCloser(bytes.NewReader([]byte(str)))
					cloned.ContentLength = int64(len(str))
					cloned.Header.Set("Content-Type", "application/octet-stream")
				} else {
					// use string placeholder
					cloned.Body = io.NopCloser(strings.NewReader(str))
					cloned.ContentLength = int64(len(str))
					cloned.Header.Set("Content-Type", "text/plain")
				}
			default:
				gologger.Verbose().Msgf("openapi: no correct content type found for body: %s\n", content)
				// LOG:	return errors.New("no correct content type found for body")
				continue
			}

			dumped, err := httputil.DumpRequestOut(cloned, true)
			if err != nil {
				return errors.Wrap(err, "could not dump request")
			}

			rr, err := httpTypes.ParseRawRequestWithURL(string(dumped), cloned.URL.String())
			if err != nil {
				return errors.Wrap(err, "could not parse raw request")
			}
			if len(pathParams) > 0 {
				rr.PathParams = maps.Clone(pathParams)
			}
			opts.callback(rr)
			continue
		}
	}
	if opts.op.RequestBody != nil {
		return nil
	}

	dumped, err := httputil.DumpRequestOut(req, true)
	if err != nil {
		return errors.Wrap(err, "could not dump request")
	}

	rr, err := httpTypes.ParseRawRequestWithURL(string(dumped), req.URL.String())
	if err != nil {
		return errors.Wrap(err, "could not parse raw request")
	}
	if len(pathParams) > 0 {
		rr.PathParams = maps.Clone(pathParams)
	}
	opts.callback(rr)
	return nil
}

// formFieldValues returns the values one form field carries. A field whose
// schema is an array carries one value per item, which is what style form with
// explode sends and what a form parser reads back; printing the slice would
// send "[a b]" as a single value. Any other value is sent as it is, and an
// array with no item still sends the field, with an empty value.
func formFieldValues(value interface{}) []string {
	switch items := value.(type) {
	case []interface{}:
		values := make([]string, 0, len(items))
		for _, item := range items {
			values = append(values, types.ToString(item))
		}
		if len(values) == 0 {
			return []string{""}
		}
		return values
	case []string:
		// A Go caller can hand a schema an example typed as []string, which
		// schema example generation keeps as it is, so the slice is split here
		// too rather than printed as "[a b]".
		if len(items) == 0 {
			return []string{""}
		}
		return items
	default:
		return []string{types.ToString(value)}
	}
}

// formFieldValuesForEncoding returns the values one form field carries, as the
// media type's encoding for that property asks. A form body repeats the key per
// item unless the encoding sets explode false, which joins the items into one
// value with the separator its style names.
func formFieldValuesForEncoding(value interface{}, encoding *openapi3.Encoding) []string {
	items := formFieldValues(value)
	if len(items) < 2 || encoding == nil {
		return items
	}
	// A form body explodes by default; the spaceDelimited and pipeDelimited
	// styles only describe the non-exploded form, so they default to false.
	explode := encoding.Style == "" || encoding.Style == "form"
	if encoding.Explode != nil {
		explode = *encoding.Explode
	}
	if explode {
		return items
	}
	separator := arraySeparator(encoding.Style)
	return []string{strings.Join(items, separator)}
}

// openapi31 reports whether the document declares OpenAPI 3.1, where a
// multipart encoding may set style and explode. OAS 3.0.3 ignores both when the
// media type is not application/x-www-form-urlencoded.
func openapi31(schema *openapi3.T) bool {
	return schema != nil && strings.HasPrefix(schema.OpenAPI, "3.1")
}

// mediaEncoding returns the encoding a media type declares for a property, or
// nil when it declares none.
func mediaEncoding(mediaType *openapi3.MediaType, property string) *openapi3.Encoding {
	if mediaType == nil || mediaType.Encoding == nil {
		return nil
	}
	return mediaType.Encoding[property]
}

// multipartBoundaryFor returns a deterministic boundary that does not occur
// in any part name or content, so a field value cannot end the body early.
//
// One pass over the parts records which suffixes of the base boundary they
// occupy, so a value that names many of them costs one scan instead of one per
// candidate.
func multipartBoundaryFor(values map[string]interface{}) string {
	occupied := make(map[int]struct{})
	for key, value := range values {
		recordBoundarySuffixes(occupied, key)
		// The part text is what formFieldValues writes for the property, one part
		// per item, so each item's own text has to be scanned for the boundary.
		for _, item := range formFieldValues(value) {
			recordBoundarySuffixes(occupied, item)
		}
	}

	for suffix := 0; ; suffix++ {
		if _, taken := occupied[suffix]; taken {
			continue
		}
		if suffix == 0 {
			return multipartBoundary
		}
		return multipartBoundary + strconv.Itoa(suffix)
	}
}

// maxBoundarySuffixDigits is how many digits of a candidate suffix are parsed.
// A candidate is the number that follows the base boundary, so a run longer
// than the digits of the largest int cannot name one that is ever chosen.
const maxBoundarySuffixDigits = 18

// boundarySuffixPrefixes is how many prefixes of a digit run are parsed, which
// is what keeps a long run from costing a parse per digit.
func boundarySuffixPrefixes(digits int) int {
	if digits > maxBoundarySuffixDigits {
		return maxBoundarySuffixDigits
	}
	return digits
}

// recordBoundarySuffixes records the suffix of every "--" + base boundary that
// text holds. The base boundary alone is suffix zero, and the ones that follow
// it carry the digits of the candidate they collide with.
func recordBoundarySuffixes(occupied map[int]struct{}, text string) {
	marker := "--" + multipartBoundary
	for {
		index := strings.Index(text, marker)
		if index < 0 {
			return
		}
		// The base boundary counts as occupied as soon as the marker appears at
		// all, which is the check this replaces.
		occupied[0] = struct{}{}
		rest := text[index+len(marker):]
		digits := 0
		for digits < len(rest) && rest[digits] >= '0' && rest[digits] <= '9' {
			digits++
		}
		// Every prefix of the digits is a candidate the text already holds:
		// "...boundary12" collides with "...boundary1" as well as with
		// "...boundary12", so each one is parsed.
		for length := 1; length <= boundarySuffixPrefixes(digits); length++ {
			if parsed, err := strconv.Atoi(rest[:length]); err == nil {
				occupied[parsed] = struct{}{}
			}
		}
		text = rest
	}
}

// extractPathParams maps 1-based non-empty path segment indices in the
// substituted path to their OpenAPI path parameter names from templatePath.
// Each template segment's concrete segment count is tracked individually so
// multi-segment or empty substitutions cannot misalign or corrupt other params.
func extractPathParams(templatePath string, substituted map[string]string) map[string]string {
	if len(substituted) == 0 {
		return nil
	}

	// Replace each "{name}" in place, as generateRequestsFromOp does with
	// strings.ReplaceAll. A template scanner such as fasttemplate reads
	// "{{id}}" differently, which shifts the indices of the segments after it
	// (#8824).
	var oldnew []string
	for k, v := range substituted {
		oldnew = append(oldnew, "{"+k+"}", v)
	}

	expander := strings.NewReplacer(oldnew...)

	var pathParams map[string]string
	concreteIdx := 0
	for _, seg := range nonEmptyPathSegments(templatePath) {
		if len(seg) > 2 && strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			name := seg[1 : len(seg)-1]
			if val, ok := substituted[name]; ok {
				valSegs := nonEmptyPathSegments(val)
				if len(valSegs) == 1 {
					if pathParams == nil {
						pathParams = make(map[string]string)
					}
					pathParams[strconv.Itoa(concreteIdx+1)] = name
				}
				concreteIdx += len(valSegs)
				continue
			}
		}

		expanded := expander.Replace(seg)
		concreteIdx += len(nonEmptyPathSegments(expanded))
	}
	return pathParams
}

func nonEmptyPathSegments(p string) []string {
	parts := strings.Split(p, "/")
	segs := make([]string, 0, len(parts))
	for _, s := range parts {
		if s != "" {
			segs = append(segs, s)
		}
	}
	return segs
}

// GetGlobalParamsForSecurityRequirement returns parameters for the first supported
// security alternative, or no parameters when anonymous access is permitted.
func GetGlobalParamsForSecurityRequirement(schema *openapi3.T, requirement *openapi3.SecurityRequirements) ([]*openapi3.ParameterRef, error) {
	return selectSecurityParameters(schema, requirement, nil)
}

// selectSecurityParameters chooses the first fully supplied alternative. If none
// is supplied, return the first supported alternative for missing-value reporting.
func selectSecurityParameters(schema *openapi3.T, requirement *openapi3.SecurityRequirements, variables map[string]interface{}) ([]*openapi3.ParameterRef, error) {
	if requirement == nil || len(*requirement) == 0 {
		return nil, nil
	}
	var fallback []*openapi3.ParameterRef
	var firstError error
	for _, security := range *requirement {
		if len(security) == 0 {
			return nil, nil
		}
		params := openapi3.NewParameters()
		complete, supported := true, true
		// Map order must not change which schemes are emitted or reported missing.
		for _, name := range mapsutil.GetSortedKeys(security) {
			var scheme *openapi3.SecuritySchemeRef
			if schema.Components != nil {
				scheme = schema.Components.SecuritySchemes[name]
			}
			if scheme == nil || scheme.Value == nil {
				if firstError == nil {
					firstError = errkit.Newf("security scheme (%s) not found in openapi file", name)
				}
				supported = false
				break
			}
			param, err := GenerateParameterFromSecurityScheme(scheme)
			if err != nil {
				if firstError == nil {
					firstError = err
				}
				supported = false
				break
			}
			params = append(params, &openapi3.ParameterRef{Value: param})
			complete = complete && types.ToString(variables[param.Name]) != ""
		}
		if !supported {
			continue
		}
		if complete {
			return params, nil
		}
		if fallback == nil {
			fallback = params
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, firstError
}

// GenerateParameterFromSecurityScheme generates an example from a schema object
func GenerateParameterFromSecurityScheme(scheme *openapi3.SecuritySchemeRef) (*openapi3.Parameter, error) {
	if !generic.EqualsAny(scheme.Value.Type, "http", "apiKey", "oauth2", "openIdConnect") {
		return nil, errkit.Newf("unsupported security scheme type (%s) found in openapi file", scheme.Value.Type)
	}
	if generic.EqualsAny(scheme.Value.Type, "oauth2", "openIdConnect") {
		// Access tokens are supplied by the caller through the Authorization variable.
		// Request generation does not acquire or refresh tokens from the provider.
		h := openapi3.NewHeaderParameter(DEFAULT_HTTP_SCHEME_HEADER).WithSchema(openapi3.NewStringSchema())
		h.Required = true
		h.Description = globalAuth
		return h, nil
	}
	if scheme.Value.Type == "http" {
		// check scheme
		if !generic.EqualsAny(scheme.Value.Scheme, "basic", "bearer") {
			return nil, errkit.Newf("unsupported security scheme (%s) found in openapi file", scheme.Value.Scheme)
		}
		// HTTP authentication schemes basic or bearer use the Authorization header
		headerName := scheme.Value.Name
		if headerName == "" {
			headerName = DEFAULT_HTTP_SCHEME_HEADER
		}
		// create parameters using the scheme
		switch scheme.Value.Scheme {
		case "basic":
			h := openapi3.NewHeaderParameter(headerName).WithSchema(openapi3.NewStringSchema())
			h.Required = true
			h.Description = globalAuth // differentiator for normal variables and global auth
			return h, nil
		case "bearer":
			h := openapi3.NewHeaderParameter(headerName).WithSchema(openapi3.NewStringSchema())
			h.Required = true
			h.Description = globalAuth // differentiator for normal variables and global auth
			return h, nil
		}

	}
	if scheme.Value.Type == "apiKey" {
		// validate name and in
		if scheme.Value.Name == "" {
			return nil, errkit.Newf("security scheme (%s) name is empty", scheme.Value.Type)
		}
		if !generic.EqualsAny(scheme.Value.In, "query", "header", "cookie") {
			return nil, errkit.Newf("unsupported security scheme (%s) in (%s) found in openapi file", scheme.Value.Type, scheme.Value.In)
		}
		// create parameters using the scheme
		switch scheme.Value.In {
		case "query":
			q := openapi3.NewQueryParameter(scheme.Value.Name).WithSchema(openapi3.NewStringSchema())
			q.Required = true
			q.Description = globalAuth // differentiator for normal variables and global auth
			return q, nil
		case "header":
			h := openapi3.NewHeaderParameter(scheme.Value.Name).WithSchema(openapi3.NewStringSchema())
			h.Required = true
			h.Description = globalAuth // differentiator for normal variables and global auth
			return h, nil
		case "cookie":
			c := openapi3.NewCookieParameter(scheme.Value.Name).WithSchema(openapi3.NewStringSchema())
			c.Required = true
			c.Description = globalAuth // differentiator for normal variables and global auth
			return c, nil
		}
	}
	return nil, errkit.Newf("unsupported security scheme type (%s) found in openapi file", scheme.Value.Type)
}

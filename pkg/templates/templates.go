//go:generate dstdocgen -path "" -structure Template -output templates_doc.go -package templates
package templates

import (
	"bytes"
	stdjson "encoding/json"
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/invopop/jsonschema"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/code"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/file"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/network"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/ssl"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/websocket"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/whois"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/schema"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	"go.uber.org/multierr"
)

// Template is a YAML input file which defines all the requests and
// other metadata for a template.
type Template struct {
	// description: |
	//   ID is the unique id for the template.
	//
	//   #### Good IDs
	//
	//   A good ID uniquely identifies what the requests in the template
	//   are doing. Let's say you have a template that identifies a git-config
	//   file on the webservers, a good name would be `git-config-exposure`. Another
	//   example name is `azure-apps-nxdomain-takeover`.
	// examples:
	//   - name: ID Example
	//     value: "\"CVE-2021-19520\""
	ID string `yaml:"id" json:"id" jsonschema:"title=id of the template,description=The Unique ID for the template,required,example=cve-2021-19520,pattern=^([a-zA-Z0-9]+[-_])*[a-zA-Z0-9]+$"`
	// description: |
	//   Info contains metadata information about the template.
	// examples:
	//   - value: exampleInfoStructure
	Info model.Info `yaml:"info" json:"info" jsonschema:"title=info for the template,description=Info contains metadata for the template,required,type=object"`
	// description: |
	//   Flow contains the execution flow for the template.
	// examples:
	//   - flow: |
	// 		for region in regions {
	//		    http(0)
	//		 }
	//		 for vpc in vpcs {
	//		    http(1)
	//		 }
	//
	Flow string `yaml:"flow,omitempty" json:"flow,omitempty" jsonschema:"title=template execution flow in js,description=Flow contains js code which defines how the template should be executed,type=string,example='flow: http(0) && http(1)'"`
	// description: |
	//   Requests contains the http request to make in the template.
	//   WARNING: 'requests' will be deprecated and will be removed in a future release. Please use 'http' instead.
	// examples:
	//   - value: exampleNormalHTTPRequest
	RequestsHTTP []*http.Request `yaml:"requests,omitempty" json:"requests,omitempty" jsonschema:"title=http requests to make,description=HTTP requests to make for the template,deprecated=true"`
	// description: |
	//   HTTP contains the http request to make in the template.
	// examples:
	//   - value: exampleNormalHTTPRequest
	// RequestsWithHTTP is placeholder(internal) only, and should not be used instead use RequestsHTTP
	// Deprecated: Use RequestsHTTP instead.
	RequestsWithHTTP []*http.Request `yaml:"http,omitempty" json:"http,omitempty" jsonschema:"title=http requests to make,description=HTTP requests to make for the template"`
	// description: |
	//   DNS contains the dns request to make in the template
	// examples:
	//   - value: exampleNormalDNSRequest
	RequestsDNS []*dns.Request `yaml:"dns,omitempty" json:"dns,omitempty" jsonschema:"title=dns requests to make,description=DNS requests to make for the template"`
	// description: |
	//   File contains the file request to make in the template
	// examples:
	//   - value: exampleNormalFileRequest
	RequestsFile []*file.Request `yaml:"file,omitempty" json:"file,omitempty" jsonschema:"title=file requests to make,description=File requests to make for the template"`
	// description: |
	//   Network contains the network request to make in the template
	//   WARNING: 'network' will be deprecated and will be removed in a future release. Please use 'tcp' instead.
	// examples:
	//   - value: exampleNormalNetworkRequest
	RequestsNetwork []*network.Request `yaml:"network,omitempty" json:"network,omitempty" jsonschema:"title=network requests to make,description=Network requests to make for the template,deprecated=true"`
	// description: |
	//   TCP contains the network request to make in the template
	// examples:
	//   - value: exampleNormalNetworkRequest
	// RequestsWithTCP is placeholder(internal) only, and should not be used instead use RequestsNetwork
	// Deprecated: Use RequestsNetwork instead.
	RequestsWithTCP []*network.Request `yaml:"tcp,omitempty" json:"tcp,omitempty" jsonschema:"title=network(tcp) requests to make,description=Network requests to make for the template"`
	// description: |
	//   Headless contains the headless request to make in the template.
	RequestsHeadless []*headless.Request `yaml:"headless,omitempty" json:"headless,omitempty" jsonschema:"title=headless requests to make,description=Headless requests to make for the template"`
	// description: |
	//   SSL contains the SSL request to make in the template.
	RequestsSSL []*ssl.Request `yaml:"ssl,omitempty" json:"ssl,omitempty" jsonschema:"title=ssl requests to make,description=SSL requests to make for the template"`
	// description: |
	//   Websocket contains the Websocket request to make in the template.
	RequestsWebsocket []*websocket.Request `yaml:"websocket,omitempty" json:"websocket,omitempty" jsonschema:"title=websocket requests to make,description=Websocket requests to make for the template"`
	// description: |
	//   WHOIS contains the WHOIS request to make in the template.
	RequestsWHOIS []*whois.Request `yaml:"whois,omitempty" json:"whois,omitempty" jsonschema:"title=whois requests to make,description=WHOIS requests to make for the template"`
	// description: |
	//   Code contains code snippets.
	RequestsCode []*code.Request `yaml:"code,omitempty" json:"code,omitempty" jsonschema:"title=code snippets to make,description=Code snippets"`
	// description: |
	//   Javascript contains the javascript request to make in the template.
	RequestsJavascript []*javascript.Request `yaml:"javascript,omitempty" json:"javascript,omitempty" jsonschema:"title=javascript requests to make,description=Javascript requests to make for the template"`

	// description: |
	//   Workflows is a yaml based workflow declaration code.
	workflows.Workflow `yaml:",inline,omitempty" jsonschema:"title=workflows to run,description=Workflows to run for the template"`
	CompiledWorkflow   *workflows.Workflow `yaml:"-" json:"-" jsonschema:"-"`

	// description: |
	//   Self Contained marks Requests for the template as self-contained
	SelfContained bool `yaml:"self-contained,omitempty" json:"self-contained,omitempty" jsonschema:"title=mark requests as self-contained,description=Mark Requests for the template as self-contained"`
	// description: |
	//  Stop execution once first match is found
	StopAtFirstMatch bool `yaml:"stop-at-first-match,omitempty" json:"stop-at-first-match,omitempty" jsonschema:"title=stop at first match,description=Stop at first match for the template"`

	// description: |
	//   Signature is the request signature method
	//   WARNING: 'signature' will be deprecated and will be removed in a future release. Prefer using 'code' protocol for writing cloud checks
	// values:
	//   - "AWS"
	Signature http.SignatureTypeHolder `yaml:"signature,omitempty" json:"signature,omitempty" jsonschema:"title=signature is the http request signature method,description=Signature is the HTTP Request signature Method,enum=AWS,deprecated=true"`

	// description: |
	//   Variables contains any variables for the current request.
	Variables variables.Variable `yaml:"variables,omitempty" json:"variables,omitempty" jsonschema:"title=variables for the http request,description=Variables contains any variables for the current request,type=object"`

	// description: |
	//   Constants contains any scalar constant for the current template
	Constants map[string]interface{} `yaml:"constants,omitempty" json:"constants,omitempty" jsonschema:"title=constant for the template,description=constants contains any constant for the template,type=object"`

	// TotalRequests is the total number of requests for the template.
	TotalRequests int `yaml:"-" json:"-"`
	// Executer is the actual template executor for running template requests
	Executer protocols.Executer `yaml:"-" json:"-"`

	Path string `yaml:"-" json:"-"`

	// Verified defines if the template signature is digitally verified
	Verified bool `yaml:"-" json:"-"`
	// TemplateVerifier is identifier verifier used to verify the template (default nuclei-templates have projectdiscovery/nuclei-templates)
	TemplateVerifier string `yaml:"-" json:"-"`
	// verificationDigest binds cached verification to the verified template and imported-file contents.
	verificationDigest [32]byte
	// verifierFingerprint binds cached verification to the verifier's public key.
	verifierFingerprint [32]byte
	// RequestsQueue contains all template requests in order (both protocol & request order)
	RequestsQueue []protocols.Request `yaml:"-" json:"-"`

	// ImportedFiles contains list of files whose contents are imported after template was compiled
	ImportedFiles []string `yaml:"-" json:"-"`
	// ExpandedIncludes is true when the template was read from a file that carries
	// include directives. The parsed template then describes content the file does
	// not hold, so a cache keyed on the file, such as the metadata index, cannot
	// store it: after an included file changes the entry still looks valid.
	ExpandedIncludes bool `yaml:"-" json:"-"`
	// importedFileContents contains the immutable contents loaded for ImportedFiles.
	importedFileContents [][]byte
	// importedFilePaths contains the files ImportedFiles were read from, absolute.
	importedFilePaths            []string
	importedFileContentsCaptured bool
}

// JSONSchemaExtend extends the Template JSON schema with richer docs, examples, and required combinations.
func (template Template) JSONSchemaExtend(base *jsonschema.Schema) {
	schema.ExtendSchema(templateMetadata, base)
	schema.ApplyAnyOfRequired(templateAnyOfRequired, base)
}

// HasCodeProtocol returns true if the template has a code protocol section
//
// Deprecated: Use [HasCodeRequest] instead.
func (template *Template) HasCodeProtocol() bool {
	return len(template.RequestsCode) > 0
}

// HasFileProtocol returns true if the template has a file protocol section.
//
// Deprecated: Use [HasFileRequest] instead.
func (template *Template) HasFileProtocol() bool {
	return len(template.RequestsFile) > 0
}

// Type returns the type of the template
func (template *Template) Type() types.ProtocolType {
	switch {
	case template.HasDNSRequest():
		return types.DNSProtocol
	case template.HasFileRequest():
		return types.FileProtocol
	case template.HasHTTPRequest():
		return types.HTTPProtocol
	case template.HasHeadlessRequest():
		return types.HeadlessProtocol
	case template.HasNetworkRequest():
		return types.NetworkProtocol
	case template.HasSSLRequest():
		return types.SSLProtocol
	case template.HasWebsocketRequest():
		return types.WebsocketProtocol
	case template.HasWHOISRequest():
		return types.WHOISProtocol
	case template.HasCodeRequest():
		return types.CodeProtocol
	case template.HasJavascriptRequest():
		return types.JavascriptProtocol
	case template.HasWorkflows():
		return types.WorkflowProtocol
	default:
		return types.InvalidProtocol
	}
}

// IsFuzzing returns true if the template is a fuzzing template
//
// Deprecated: Use [IsFuzzableRequest] instead.
func (template *Template) IsFuzzing() bool {
	if len(template.RequestsHTTP) == 0 && len(template.RequestsHeadless) == 0 {
		// fuzzing is only supported for http and headless protocols
		return false
	}
	if len(template.RequestsHTTP) > 0 {
		for _, request := range template.RequestsHTTP {
			if len(request.Fuzzing) > 0 {
				return true
			}
		}
	}
	if len(template.RequestsHeadless) > 0 {
		for _, request := range template.RequestsHeadless {
			if len(request.Fuzzing) > 0 {
				return true
			}
		}
	}
	return false
}

// UsesRequestSignature returns true if the template uses a request signature like AWS
func (template *Template) UsesRequestSignature() bool {
	return template.Signature.Value.String() != ""
}

// validateAllRequestIDs check if that protocol already has given id if not
// then is is manually set to proto_index
func (template *Template) validateAllRequestIDs() {
	// this is required in multiprotocol and flow where we save response variables
	// and all other data in template context if template as two requests in a protocol
	// then it is overwritten to avoid this we use proto_index as request ID
	if template.HasCodeRequest(1) {
		for i, req := range template.RequestsCode {
			if req.ID == "" {
				req.ID = req.Type().String() + "_" + strconv.Itoa(i+1)
			}
		}
	}

	if template.HasDNSRequest(1) {
		for i, req := range template.RequestsDNS {
			if req.ID == "" {
				req.ID = req.Type().String() + "_" + strconv.Itoa(i+1)
			}
		}
	}

	if template.HasFileRequest(1) {
		for i, req := range template.RequestsFile {
			if req.ID == "" {
				req.ID = req.Type().String() + "_" + strconv.Itoa(i+1)
			}
		}
	}

	if template.HasHTTPRequest(1) {
		for i, req := range template.RequestsHTTP {
			if req.ID == "" {
				req.ID = req.Type().String() + "_" + strconv.Itoa(i+1)
			}
		}
	}

	if template.HasHeadlessRequest(1) {
		for i, req := range template.RequestsHeadless {
			if req.ID == "" {
				req.ID = req.Type().String() + "_" + strconv.Itoa(i+1)
			}
		}
	}

	if template.HasNetworkRequest(1) {
		for i, req := range template.RequestsNetwork {
			if req.ID == "" {
				req.ID = req.Type().String() + "_" + strconv.Itoa(i+1)
			}
		}
	}

	if template.HasSSLRequest(1) {
		for i, req := range template.RequestsSSL {
			if req.ID == "" {
				req.ID = req.Type().String() + "_" + strconv.Itoa(i+1)
			}
		}
	}

	if template.HasWebsocketRequest(1) {
		for i, req := range template.RequestsWebsocket {
			if req.ID == "" {
				req.ID = req.Type().String() + "_" + strconv.Itoa(i+1)
			}
		}
	}

	if template.HasWHOISRequest(1) {
		for i, req := range template.RequestsWHOIS {
			if req.ID == "" {
				req.ID = req.Type().String() + "_" + strconv.Itoa(i+1)
			}
		}
	}

	if template.HasJavascriptRequest(1) {
		for i, req := range template.RequestsJavascript {
			if req.ID == "" {
				req.ID = req.Type().String() + "_" + strconv.Itoa(i+1)
			}
		}
	}
}

// MarshalYAML forces recursive struct validation during marshal operation
func (template *Template) MarshalYAML() ([]byte, error) {
	out, marshalErr := yaml.Marshal(template)
	// Use shared validator to avoid rebuilding struct cache for every template marshal
	errValidate := tplValidator.Struct(template)
	return out, multierr.Append(marshalErr, errValidate)
}

// mergeProtocolAliases moves the requests given under the http and tcp keys
// into RequestsHTTP and RequestsNetwork, which is where the rest of the code
// reads them, and rejects a template that uses both spellings of a protocol.
func (template *Template) mergeProtocolAliases() error {
	if HasRequest(template.RequestsHTTP) && HasRequest(template.RequestsWithHTTP) {
		return errkit.New("use http or requests, both are not supported", "tag", "invalid_template")
	}

	if HasRequest(template.RequestsNetwork) && HasRequest(template.RequestsWithTCP) {
		return errkit.New("use tcp or network, both are not supported", "tag", "invalid_template")
	}

	if HasRequest(template.RequestsWithHTTP) {
		template.RequestsHTTP = template.RequestsWithHTTP
		template.RequestsWithHTTP = nil
	}

	if HasRequest(template.RequestsWithTCP) {
		template.RequestsNetwork = template.RequestsWithTCP
		template.RequestsWithTCP = nil
	}
	return nil
}

// UnmarshalYAML forces recursive struct validation after unmarshal operation
func (template *Template) UnmarshalYAML(unmarshal func(interface{}) error) error {
	type Alias Template
	alias := &Alias{}
	err := unmarshal(alias)
	if err != nil {
		return err
	}
	*template = Template(*alias)

	if !ReTemplateID.MatchString(template.ID) {
		return errkit.New("template id must match expression "+ReTemplateID.String(), "tag", "invalid_template")
	}

	info := template.Info
	if utils.IsBlank(info.Name) {
		return errkit.New("no template name field provided", "tag", "invalid_template")
	}

	if info.Authors.IsEmpty() {
		return errkit.New("no template author field provided", "tag", "invalid_template")
	}

	if template.HasHTTPRequest() || template.HasNetworkRequest() {
		_ = deprecatedProtocolNameTemplates.Set(template.ID, true)
	}

	if err := template.mergeProtocolAliases(); err != nil {
		return err
	}

	err = tplValidator.Struct(template)
	if err != nil {
		return err
	}

	// check if the template contains more than 1 protocol request
	// if so  preserve the order of the protocols and requests
	if template.hasMultipleRequests() {
		var tempmap yaml.MapSlice

		err = unmarshal(&tempmap)
		if err != nil {
			return errkit.Wrapf(err, "failed to unmarshal multi protocol template %s", template.ID)
		}

		arr := []string{}
		for _, v := range tempmap {
			key, ok := v.Key.(string)
			if !ok {
				continue
			}

			arr = append(arr, key)
		}

		// add protocols to the protocol stack (the idea is to preserve the order of the protocols)
		template.addRequestsToQueue(arr...)
	}

	return nil
}

// ImportFileRefs checks if sensitive fields like `flow` , `source` in code protocol are referencing files
// instead of actual javascript / engine code if so it loads the file contents and replaces the reference
func (template *Template) ImportFileRefs(options *protocols.ExecutorOptions) error {
	var errs []error
	template.importedFileContentsCaptured = true

	loadFile := func(source string) (string, bool) {
		// A helper that sits next to the template is read from there. Without
		// this the reference goes to the loader as written, and the loader's
		// rule (GetValidAbsPath) looks in the templates directory and then the
		// template's own directory: a sibling outside the templates directory is
		// reached by that second rule, not by the process working directory,
		// which no helper read uses. A reference with no sibling keeps the
		// loader's own order, so a helper in the templates directory still wins
		// over a same-named file beside the template.
		helperPath := source
		if sibling, ok := helperFileSibling(source, options.TemplatePath); ok {
			helperPath = sibling
		}

		// load file respecting sandbox
		data, err := options.Options.LoadHelperFile(helperPath, options.TemplatePath, options.Catalog)
		if err == nil {
			defer func() {
				_ = data.Close()
			}()

			bin, err := io.ReadAll(data)
			if err == nil {
				template.ImportedFiles = append(template.ImportedFiles, source)
				template.importedFileContents = append(template.importedFileContents, bytes.Clone(bin))
				template.importedFilePaths = append(template.importedFilePaths, openedFilePath(data, helperPath))
				return string(bin), true
			} else {
				errs = append(errs, err)
			}
		} else {
			errs = append(errs, err)
		}

		return "", false
	}

	// helperFile resolves a single-line source to the file it references, or
	// reports that it is an inline snippet. A reference is looked up the way
	// the loader resolves every other helper file: relative to the template's
	// own directory, then as given. Resolving it against the process working
	// directory only made an import depend on where nuclei was started from, so
	// the same template was signed, verified and run against different content
	// depending on the directory.
	helperFile := func(source string) bool {
		if strings.ContainsRune(source, '\n') {
			return false
		}
		for _, candidate := range helperFileCandidates(source, options.TemplatePath) {
			if fileutil.FileExists(candidate) {
				return true
			}
		}
		return false
	}

	// for code protocol requests
	//
	// The same request is reachable through its protocol list and through
	// RequestsQueue, so a field is resolved once. A second pass would read the
	// loaded contents as a reference and could replace them with the contents
	// of a file that happens to carry that name.
	resolved := make(map[*string]struct{})
	resolve := func(source *string) {
		if source == nil {
			return
		}
		if _, ok := resolved[source]; ok {
			return
		}
		resolved[source] = struct{}{}

		// simple test to check if source is a file or a snippet. The probe only
		// decides that the reference names a file at all; loadFile reads the
		// sibling when the template has one, and otherwise hands the reference to
		// the loader as written: in the sandbox that resolves it against the
		// templates directory and then the working directory, and with
		// -allow-local-file-access the loader opens it from the working directory
		// alone.
		if !helperFile(*source) {
			return
		}
		if val, ok := loadFile(*source); ok {
			*source = val
		}
	}

	for _, request := range template.RequestsCode {
		resolve(&request.Source)
	}

	// for javascript protocol code references
	for _, request := range template.RequestsJavascript {
		resolve(&request.Code)
	}

	// flow code references
	if template.IsFlowTemplate() {
		if filepath.Ext(template.Flow) == ".js" {
			if helperFile(template.Flow) {
				if val, ok := loadFile(template.Flow); ok {
					template.Flow = val
				}
			}
		}

		options.Flow = template.Flow
	}

	// for multiprotocol requests
	// mutually exclusive with flow
	if HasRequest(template.RequestsQueue) && template.Flow == "" {
		// this is most likely a multiprotocol template
		for _, request := range template.RequestsQueue {
			switch request := request.(type) {
			case *code.Request:
				resolve(&request.Source)
			case *javascript.Request:
				resolve(&request.Code)
			}
		}
	}

	return multierr.Combine(errs...)
}

// helperFileSibling returns the path of a helper that sits next to the
// template, when there is one.
func helperFileSibling(source, templatePath string) (string, bool) {
	if strings.ContainsRune(source, '\n') || filepath.IsAbs(source) || templatePath == "" {
		return "", false
	}

	sibling := filepath.Join(filepath.Dir(templatePath), source)
	if absolute, err := filepath.Abs(sibling); err == nil {
		sibling = absolute
	}
	if sibling == source || !fileutil.FileExists(sibling) {
		return "", false
	}

	return sibling, true
}

// helperFileCandidates returns the paths a helper reference can name, in the
// order they are looked up: relative to the template's own directory, then in
// the templates directory, then as given. They are only probed for existence. A
// candidate found by the probe is what loadFile then reads; with none the
// reference goes to the loader as written, and which file that names is the
// loader's rule: the templates directory, then the template's own directory
// (GetValidAbsPath). The process working directory is not one of them: a helper
// is opened from there only with -allow-local-file-access, which skips the
// resolution entirely.
func helperFileCandidates(source, templatePath string) []string {
	if filepath.IsAbs(source) {
		return []string{source}
	}

	candidates := make([]string, 0, 3)
	if templatePath != "" {
		if sibling := filepath.Join(filepath.Dir(templatePath), source); sibling != source {
			candidates = append(candidates, sibling)
		}
	}
	// A helper that lives in the configured templates directory is loaded from
	// there by the sandbox rules, so the probe has to look there too or the
	// reference would be taken for an inline snippet.
	if templatesDir := config.DefaultConfig.GetTemplateDir(); templatesDir != "" {
		candidates = append(candidates, filepath.Join(templatesDir, source))
	}

	return append(candidates, source)
}

// GetFileImports returns a list of files that are imported by the template
func (template *Template) GetFileImports() []string {
	return template.ImportedFiles
}

// GetFileImportPaths returns the files whose contents the signature binds,
// absolute, in the order they were read. A template's payload files are loaded
// through the same loader but are not part of the signed content, so they are
// not listed here.
func (template *Template) GetFileImportPaths() []string {
	return template.importedFilePaths
}

// openedFilePath reports the file a helper read came from, absolute so a report
// names one file wherever the command was run from. The loader opens the file it
// resolved, so that name is the file the signature binds, not the reference the
// template wrote.
func openedFilePath(data io.ReadCloser, fallback string) string {
	path := fallback
	if named, ok := data.(interface{ Name() string }); ok && named.Name() != "" {
		path = named.Name()
	}
	if absolute, err := filepath.Abs(path); err == nil {
		return absolute
	}

	return path
}

// GetFileImportContents returns a copy of the imported-file content snapshot.
// The second result reports whether ImportFileRefs captured a snapshot.
func (template *Template) GetFileImportContents() ([][]byte, bool) {
	if !template.importedFileContentsCaptured {
		return nil, false
	}

	contents := make([][]byte, len(template.importedFileContents))
	for i, content := range template.importedFileContents {
		contents[i] = bytes.Clone(content)
	}
	return contents, true
}

// addRequestsToQueue adds protocol requests to the queue and preserves order of the protocols and requests
func (template *Template) addRequestsToQueue(keys ...string) {
	// The deprecated spellings address the same request list as the current
	// one, so a document carrying both (one of them empty, or the both-
	// spellings check would have failed) must not queue the protocol twice.
	seen := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		canonical := key
		switch key {
		case "requests":
			canonical = types.HTTPProtocol.String()
		case "network":
			canonical = types.NetworkProtocol.String()
		}
		if _, ok := seen[canonical]; ok {
			continue
		}
		seen[canonical] = struct{}{}

		switch key {
		case types.DNSProtocol.String():
			template.RequestsQueue = append(template.RequestsQueue, template.convertRequestToProtocolsRequest(template.RequestsDNS)...)
		case types.FileProtocol.String():
			template.RequestsQueue = append(template.RequestsQueue, template.convertRequestToProtocolsRequest(template.RequestsFile)...)
		case types.HTTPProtocol.String():
			template.RequestsQueue = append(template.RequestsQueue, template.convertRequestToProtocolsRequest(template.RequestsHTTP)...)
		case types.HeadlessProtocol.String():
			template.RequestsQueue = append(template.RequestsQueue, template.convertRequestToProtocolsRequest(template.RequestsHeadless)...)
		case types.NetworkProtocol.String():
			template.RequestsQueue = append(template.RequestsQueue, template.convertRequestToProtocolsRequest(template.RequestsNetwork)...)
		case types.SSLProtocol.String():
			template.RequestsQueue = append(template.RequestsQueue, template.convertRequestToProtocolsRequest(template.RequestsSSL)...)
		case types.WebsocketProtocol.String():
			template.RequestsQueue = append(template.RequestsQueue, template.convertRequestToProtocolsRequest(template.RequestsWebsocket)...)
		case types.WHOISProtocol.String():
			template.RequestsQueue = append(template.RequestsQueue, template.convertRequestToProtocolsRequest(template.RequestsWHOIS)...)
		case types.CodeProtocol.String():
			template.RequestsQueue = append(template.RequestsQueue, template.convertRequestToProtocolsRequest(template.RequestsCode)...)
		case types.JavascriptProtocol.String():
			template.RequestsQueue = append(template.RequestsQueue, template.convertRequestToProtocolsRequest(template.RequestsJavascript)...)
			// for deprecated protocols
		case "requests":
			template.RequestsQueue = append(template.RequestsQueue, template.convertRequestToProtocolsRequest(template.RequestsHTTP)...)
		case "network":
			template.RequestsQueue = append(template.RequestsQueue, template.convertRequestToProtocolsRequest(template.RequestsNetwork)...)
		}
	}
}

// hasMultipleRequests checks if the template has multiple requests
// if so it preserves the order of the request during compile and execution
func (template *Template) hasMultipleRequests() bool {
	counter := len(template.RequestsDNS) + len(template.RequestsFile) +
		len(template.RequestsHTTP) + len(template.RequestsHeadless) +
		len(template.RequestsNetwork) + len(template.RequestsSSL) +
		len(template.RequestsWebsocket) + len(template.RequestsWHOIS) +
		len(template.RequestsCode) + len(template.RequestsJavascript)
	return counter > 1
}

// MarshalJSON forces recursive struct validation during marshal operation
func (template *Template) MarshalJSON() ([]byte, error) {
	type TemplateAlias Template //avoid recursion
	out, marshalErr := json.Marshal((*TemplateAlias)(template))
	errValidate := tplValidator.Struct(template)
	return out, multierr.Append(marshalErr, errValidate)
}

// templateAlias is an internal alias of [Template] that intentionally
// drops Template's custom JSON/YAML methods so the JSON decoder reflects
// over the underlying fields. Used by both the lax and strict JSON paths.
type templateAlias Template

// UnmarshalJSON forces recursive struct validation after unmarshal operation.
// This is the permissive path used by external callers of [json.Unmarshal];
// strict template loading goes through [Template.unmarshalJSONStrict] which
// is what the parser uses by default — see [Parser.ParseTemplate].
func (template *Template) UnmarshalJSON(data []byte) error {
	alias := &templateAlias{}
	if err := json.Unmarshal(data, alias); err != nil {
		return err
	}
	*template = Template(*alias)
	return template.finalizeFromJSON(data)
}

// unmarshalJSONStrict is the strict equivalent of [Template.UnmarshalJSON]:
// it rejects unknown fields and any trailing data after the JSON document,
// matching the [yaml.UnmarshalStrict] semantics used for YAML templates.
//
// The encoding/json contract cannot propagate [DisallowUnknownFields] through
// a custom [Template.UnmarshalJSON], so the strict path decodes into the
// internal alias directly. Per-call (rather than a process-wide toggle) so
// concurrent parsers with different strictness settings (cf. #6322) cannot
// interfere with each other.
func (template *Template) unmarshalJSONStrict(data []byte) error {
	alias := &templateAlias{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(alias); err != nil {
		return err
	}
	// Reject trailing data after the first JSON value. json.Decoder by
	// design only consumes one top-level value, so without this check a
	// template like `{"id":"a",...}{"id":"hijack",...}` would silently
	// load the first document. A second Decode into a throwaway must
	// return io.EOF (i.e. only whitespace remained).
	var rest interface{}
	if err := dec.Decode(&rest); err != io.EOF {
		if err == nil {
			return errkit.Newf("unexpected trailing data after JSON template")
		}
		return err
	}
	*template = Template(*alias)
	return template.finalizeFromJSON(data)
}

// jsonObjectKeys returns the keys of a JSON object in the order they appear,
// each one once. Decoding into a Go map would give them in random order, and
// the order of the protocol keys is the order the requests run in.
func jsonObjectKeys(data []byte) ([]string, error) {
	decoder := stdjson.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil {
		return nil, err
	} else if delim, ok := token.(stdjson.Delim); !ok || delim != '{' {
		return nil, errkit.Newf("expected a JSON object")
	}

	var keys []string
	seen := map[string]struct{}{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := token.(string)
		if !ok {
			return nil, errkit.Newf("invalid JSON object key")
		}
		if _, duplicate := seen[key]; !duplicate {
			seen[key] = struct{}{}
			keys = append(keys, key)
		}
		var skip stdjson.RawMessage
		if err := decoder.Decode(&skip); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

// finalizeFromJSON runs the post-decode struct validation and multi-protocol
// bookkeeping shared by the lax and strict JSON paths.
func (template *Template) finalizeFromJSON(data []byte) error {
	if err := template.mergeProtocolAliases(); err != nil {
		return err
	}
	if err := tplValidator.Struct(template); err != nil {
		return err
	}
	// check if the template contains more than 1 protocol request
	// if so  preserve the order of the protocols and requests
	if template.hasMultipleRequests() {
		keys, err := jsonObjectKeys(data)
		if err != nil {
			return errkit.Wrapf(err, "failed to unmarshal multi protocol template %s", template.ID)
		}
		template.addRequestsToQueue(keys...)
	}
	return nil
}

// Requirements holds the required options for a template to be enabled.
//
// Deprecated: use [Template.RequiredCapabilities] instead.
type Requirements struct {
	Headless      bool
	Code          bool
	DAST          bool
	SelfContained bool
	File          bool
}

// Requirements returns what options must be enabled for the template to run.
//
// Deprecated: use [Template.RequiredCapabilities] instead.
func (template *Template) Requirements() Requirements {
	return Requirements{
		Headless:      template.HasHeadlessRequest(),
		Code:          template.HasCodeRequest(),
		DAST:          template.IsFuzzableRequest(),
		SelfContained: template.SelfContained,
		File:          template.HasFileRequest(),
	}
}

// Capabilities represents the enabled options/capabilities.
//
// Deprecated: use [CapabilitySet] and [CapabilitiesFromOptions] instead.
type Capabilities struct {
	Headless      bool
	Code          bool
	DAST          bool
	SelfContained bool
	File          bool
}

// IsEnabledFor checks if all template requirements are satisfied by the given
// capabilities.
//
// Deprecated: use [Template.MissingCapabilities] instead.
func (template *Template) IsEnabledFor(caps Capabilities) bool {
	return len(template.MissingCapabilities(caps.toCapabilitySet())) == 0
}

func (caps Capabilities) toCapabilitySet() CapabilitySet {
	return CapabilitySet{
		CapabilityHeadless:      caps.Headless,
		CapabilityCode:          caps.Code,
		CapabilityDAST:          caps.DAST,
		CapabilitySelfContained: caps.SelfContained,
		CapabilityFile:          caps.File,
	}
}

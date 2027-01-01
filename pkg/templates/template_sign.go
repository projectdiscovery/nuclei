package templates

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/signer"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	yaml "github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/projectdiscovery/utils/errkit"
)

// Due to file references in sensitive fields of template
// ex: javascript code in flow or bash command in code.Source etc
// signing / verifying template is only possible after loading the template
// with these fields resolved

var (
	defaultOpts *types.Options = types.DefaultOptions()
	initOnce                   = sync.OnceFunc(func() {
		_ = protocolstate.Init(defaultOpts)
		_ = protocolinit.Init(defaultOpts)
	})
	ErrNotATemplate = errkit.New("given filePath is not a template", "tag", "signer")
)

// UseOptionsForSigner sets the options to use for signing templates
// instead of default options
func UseOptionsForSigner(opts *types.Options) {
	defaultOpts = opts
}

// New Signer/Verification logic requires it to load content of file references
// and this is done respecting sandbox restrictions to avoid any security issues
// AllowLocalFileAccess is a function that allows local file access by disabling sandbox restrictions
// and **MUST** be called before signing / verifying any templates for initialization
func TemplateSignerLFA() {
	defaultOpts.AllowLocalFileAccess = true
}

// VerifyTemplateSignature verifies the signature of the template
// using default signers
func VerifyTemplateSignature(templatePath string) (bool, error) {
	template, _, err := getTemplate(templatePath)
	if err != nil {
		return false, err
	}
	return template.Verified, nil
}

// CanSignTemplatePath reports whether -sign can sign the file at templatePath:
// a YAML template, with the extension matched case-insensitively as the loader
// matches it. JSON templates cannot carry the digest line, and workflows are
// rejected once they are loaded.
func CanSignTemplatePath(templatePath string) bool {
	return config.GetTemplateFormatFromExt(templatePath) == config.YAML
}

// SignTemplate signs the template using custom signer
func SignTemplate(templateSigner *signer.TemplateSigner, templatePath string) error {
	// sign templates requires code files such as javascript bash command to be included
	// in template hence we first load template and append such resolved file references to content
	initOnce()

	// signing is only supported on yaml nuclei templates
	if !CanSignTemplatePath(templatePath) {
		return ErrNotATemplate
	}

	// Compiling a signed JavaScript template runs its init code, which must never
	// happen while signing with the ProjectDiscovery key.
	isProjectDiscovery := templateSigner.IsProjectDiscovery()
	load := getTemplate
	if isProjectDiscovery {
		load = getTemplateWithoutCompiling
	}

	template, bin, err := load(templatePath)
	if err != nil {
		// A template whose requests all come from an include does not parse here:
		// the parse reads the file as written, and the directive is a comment to
		// it, so the failure reads "no requests defined" and says nothing about
		// the reason the file cannot be signed. The bytes are read even when the
		// parse fails, so the refusal is asked of them first.
		if refuseErr := RefuseIncludeForSigning(bin); refuseErr != nil {
			return errkit.Wrap(refuseErr, "template "+templatePath)
		}
		return errkit.Wrap(err, "failed to get template from disk")
	}
	if len(template.Workflows) > 0 {
		// signing workflows is not supported at least yet
		return ErrNotATemplate
	}
	if err := RefuseIncludeForSigning(bin); err != nil {
		return errkit.Wrap(err, "template "+templatePath)
	}
	if !template.Verified {
		content := templateSigner.ContentToSign(bin)
		signatureData, err := templateSigner.Sign(bin, template)
		if err != nil {
			return err
		}
		buff := bytes.NewBuffer(content)
		buff.WriteString("\n" + signatureData)
		if isProjectDiscovery {
			// never publish a signature that nuclei would refuse
			if verified, err := templateSigner.Verify(buff.Bytes(), template); err != nil || !verified {
				return errkit.Newf("new signature does not verify, check that the key and certificate match: %v", err)
			}
		}
		return os.WriteFile(templatePath, buff.Bytes(), 0644)
	}
	return nil
}

func getTemplate(templatePath string) (*Template, []byte, error) {
	return loadTemplate(templatePath, func(data []byte, options *protocols.ExecutorOptions) (*Template, error) {
		return ParseTemplateFromReader(bytes.NewReader(data), nil, options)
	})
}

// getTemplateWithoutCompiling parses and verifies a template without running
// any code from it.
func getTemplateWithoutCompiling(templatePath string) (*Template, []byte, error) {
	return loadTemplate(templatePath, func(data []byte, options *protocols.ExecutorOptions) (*Template, error) {
		processed := data
		for _, preprocessor := range getPreprocessors(nil) {
			if preprocessor.Exists(processed) {
				processed, _ = preprocessor.ProcessNReturnData(processed)
			}
		}

		template, err := parseTemplateNoVerify(processed, templateFormatForData(data, options), options, true)
		if err != nil {
			return nil, err
		}

		applyTemplateVerification(template, data)

		return template, nil
	})
}

func loadTemplate(templatePath string, parse func([]byte, *protocols.ExecutorOptions) (*Template, error)) (*Template, []byte, error) {
	catalog := disk.NewCatalog(filepath.Dir(templatePath))
	executerOpts := &protocols.ExecutorOptions{
		Catalog:      catalog,
		Options:      defaultOpts,
		TemplatePath: templatePath,
		Parser:       NewParser(),
	}
	bin, err := os.ReadFile(templatePath)
	if err != nil {
		return nil, bin, err
	}
	template, err := parse(bin, executerOpts)
	if err != nil {
		return nil, bin, errkit.Wrap(err, "failed to parse template")
	}
	return template, bin, nil
}

// ErrIncludeCannotBeSigned is returned when a template that carries an include
// directive is signed. The digest covers the file as written, the included
// content is not part of it, and the loader refuses a signed template that
// carries a directive, so signing one would produce a file that cannot be
// loaded. Both signing entry points, the command line and the SDK, ask this.
var ErrIncludeCannotBeSigned = errors.New("carries include directives and cannot be signed: the included content is not part of the signed bytes, so the signed template would be rejected when it is loaded")

// RefuseIncludeForSigning returns ErrIncludeCannotBeSigned when data carries an
// include directive.
func RefuseIncludeForSigning(data []byte) error {
	if yaml.HasIncludes(data) {
		return ErrIncludeCannotBeSigned
	}
	return nil
}

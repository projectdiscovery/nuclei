package templates

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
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

// TemplateSignerLFA allows local file access for signing and verifying.
//
// Deprecated: signing and verifying a named template read that template's own
// imports, so they no longer need the sandbox restrictions lifted first. The
// sandbox exists to keep an untrusted template from reading local files during
// a scan; it is not the boundary for a file the user asked to sign.
func TemplateSignerLFA() {
	defaultOpts.AllowLocalFileAccess = true
}

// VerifyTemplateSignature verifies the signature of the template
// using default signers
func VerifyTemplateSignature(templatePath string) (bool, error) {
	template, _, _, err := getTemplate(templatePath)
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
	_, _, err := SignTemplateImports(templateSigner, templatePath)

	return err
}

// SignTemplateImports signs the template and returns the import paths the
// signature binds, so a caller can show what was signed. The second result
// reports whether a signature was written: a template that already verifies is
// left alone, and a caller must not report that it was signed.
func SignTemplateImports(templateSigner *signer.TemplateSigner, templatePath string) ([]string, bool, error) {
	// sign templates requires code files such as javascript bash command to be included
	// in template hence we first load template and append such resolved file references to content
	initOnce()

	// signing is only supported on yaml nuclei templates
	if !CanSignTemplatePath(templatePath) {
		return nil, false, ErrNotATemplate
	}

	template, bin, imports, err := getTemplate(templatePath)
	if err != nil {
		// A template whose requests all come from an include does not parse here:
		// the parse reads the file as written, and the directive is a comment to
		// it, so the failure reads "no requests defined" and says nothing about
		// the reason the file cannot be signed. The bytes are read even when the
		// parse fails, so the refusal is asked of them first.
		if refuseErr := RefuseIncludeForSigning(bin); refuseErr != nil {
			return nil, false, errkit.Wrap(refuseErr, "template "+templatePath)
		}
		return nil, false, errkit.Wrap(err, "failed to get template from disk")
	}
	if len(template.Workflows) > 0 {
		// signing workflows is not supported at least yet
		return nil, false, ErrNotATemplate
	}
	if err := RefuseIncludeForSigning(bin); err != nil {
		return nil, false, errkit.Wrap(err, "template "+templatePath)
	}

	if template.Verified {
		return imports, false, nil
	}

	_, content := signer.ExtractSignatureAndContent(bin)
	signatureData, err := templateSigner.Sign(bin, template)
	if err != nil {
		return nil, false, err
	}
	buff := bytes.NewBuffer(content)
	buff.WriteString("\n" + signatureData)

	if writeErr := os.WriteFile(templatePath, buff.Bytes(), 0644); writeErr != nil {
		return nil, false, writeErr
	}

	return imports, true, nil
}

func getTemplate(templatePath string) (*Template, []byte, []string, error) {
	templateCatalog := disk.NewCatalog(filepath.Dir(templatePath))
	// The imports of the named template are part of what a signature covers, so
	// they are read even where the sandbox would refuse them for a scan.
	// Otherwise a template whose helper file sits next to it, outside the
	// templates directory or the home directory, could be neither signed nor
	// verified: both failed with "access to helper file denied".
	//
	// A relative import is read from the template's own directory, which is
	// where templates keep their helpers. Without the sandbox this loader would
	// otherwise open the reference against the process working directory, so
	// signing depended on where nuclei was started from.
	options := defaultOpts.Copy()
	options.AllowLocalFileAccess = true
	options.LoadHelperFileFunction = func(helperFile, templatePath string, catalog catalog.Catalog) (io.ReadCloser, error) {
		// Read the import the way a scan resolves it, so a signature covers the
		// file a scan would load. GetValidAbsPath answers that for the allowed
		// cases (the templates directory, then the template's own directory);
		// when the sandbox rules refuse a path that is still the right one,
		// signing reads it from the template's directory or as written, because
		// the sandbox keeps an untrusted template from reading local files
		// during a scan and is not the boundary for a file the user asked to
		// sign.
		candidates := make([]string, 0, 3)
		if resolved, err := options.GetValidAbsPath(helperFile, templatePath); err == nil && resolved != "" {
			candidates = append(candidates, resolved)
		}
		if !filepath.IsAbs(helperFile) && templatePath != "" {
			candidates = append(candidates, filepath.Join(filepath.Dir(templatePath), helperFile))
		}
		candidates = append(candidates, helperFile)

		var openErr error
		for _, resolved := range candidates {
			// Only a regular file can be an import. A directory fails on the
			// read, a named pipe blocks until a writer appears, and a device such
			// as /dev/zero never reaches EOF. A scan refuses the same path in
			// defaultLoadHelperFile, so signing and verifying refuse it here too
			// instead of binding a signature to whatever the node returns.
			info, statErr := os.Stat(resolved)
			if statErr != nil {
				openErr = statErr
				continue
			}
			if !info.Mode().IsRegular() {
				return nil, errkit.Newf("helper file %v is not a regular file", resolved)
			}
			file, err := os.Open(resolved)
			if err == nil {
				return file, nil
			}
			openErr = err
		}

		return nil, errkit.Wrapf(openErr, "could not read the import %s", helperFile)
	}

	executerOpts := &protocols.ExecutorOptions{
		Catalog:      templateCatalog,
		Options:      options,
		TemplatePath: templatePath,
		Parser:       NewParser(),
	}
	bin, err := os.ReadFile(templatePath)
	if err != nil {
		return nil, bin, nil, err
	}
	template, err := ParseTemplateFromReader(bytes.NewReader(bin), nil, executerOpts)
	if err != nil {
		return nil, bin, nil, errkit.Wrap(err, "failed to parse template")
	}
	// ImportFileRefs records the files it read, so the caller can show what the
	// signature binds rather than the references as the template wrote them: the
	// same reference can name a different file from another directory. Payload
	// files are loaded through the same loader but are not signed, so they are
	// not part of this list.
	return template, bin, template.GetFileImportPaths(), nil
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

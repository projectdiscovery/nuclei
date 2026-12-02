package signer

import (
	"errors"
	"fmt"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/keys"
	"github.com/projectdiscovery/utils/errkit"
)

// DefaultTemplateVerifiers contains the default template verifiers
var DefaultTemplateVerifiers []*TemplateSigner

func init() {
	h := &KeyHandler{
		UserCert: keys.NucleiCert,
	}
	if err := h.ParseUserCert(); err != nil {
		gologger.Error().Msgf("Could not parse pd nuclei certificate: %s\n", err)
		return
	}
	DefaultTemplateVerifiers = append(DefaultTemplateVerifiers, &TemplateSigner{handler: h})

	// try to load default user cert
	usr, err := readUserVerifier(config.DefaultConfig.GetKeysDir())
	if err != nil {
		gologger.Warning().Msgf("could not load user certificate: %s\n", err)
	}
	if usr != nil {
		DefaultTemplateVerifiers = append(DefaultTemplateVerifiers, &TemplateSigner{handler: usr})
	}
}

// readUserVerifier loads the user certificate. A missing certificate is not
// an error; any other failure, such as an oversized file, is returned so the
// caller can report it instead of dropping the cert silently.
func readUserVerifier(dir string) (*KeyHandler, error) {
	usr := &KeyHandler{}
	if err := usr.ReadCert(CertEnvVarName, dir); err != nil {
		if errors.Is(err, ErrNoCertificate) {
			return nil, nil
		}
		return nil, err
	}
	if err := usr.ParseUserCert(); err != nil {
		return nil, fmt.Errorf("malformed user cert found: %w", err)
	}
	return usr, nil
}

// AddSignerToDefault adds a signer to the default list of signers
func AddSignerToDefault(s *TemplateSigner) error {
	if s == nil {
		return errkit.New("signer is nil")
	}
	DefaultTemplateVerifiers = append(DefaultTemplateVerifiers, s)
	return nil
}

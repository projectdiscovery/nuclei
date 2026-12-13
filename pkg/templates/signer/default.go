package signer

import (
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/keys"
	"github.com/projectdiscovery/utils/errkit"
)

// DefaultTemplateVerifiers contains the default template verifiers
var DefaultTemplateVerifiers []*TemplateSigner

// defaultVerifiersMu guards DefaultTemplateVerifiers. The slice is appended
// at init and can grow at runtime through AddSignerToDefault while the
// engine reads it during template compilation, so every runtime mutation and
// read outside init goes through it.
var defaultVerifiersMu sync.RWMutex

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

// DefaultVerifiers returns a copy of the default template verifiers. The
// list can grow at runtime through AddSignerToDefault, so callers iterating
// it must work on a snapshot instead of the shared slice.
func DefaultVerifiers() []*TemplateSigner {
	defaultVerifiersMu.RLock()
	defer defaultVerifiersMu.RUnlock()
	return slices.Clone(DefaultTemplateVerifiers)
}

// IsDefaultVerifier reports whether s is currently a default verifier. It is
// the allocation-free alternative to slices.Contains(DefaultVerifiers(), s)
// for hot paths such as the verification cache lookup.
func IsDefaultVerifier(s *TemplateSigner) bool {
	defaultVerifiersMu.RLock()
	defer defaultVerifiersMu.RUnlock()
	return slices.Contains(DefaultTemplateVerifiers, s)
}

// AddSignerToDefault adds a signer to the default list of signers
func AddSignerToDefault(s *TemplateSigner) error {
	if s == nil {
		return errkit.New("signer is nil")
	}
	defaultVerifiersMu.Lock()
	DefaultTemplateVerifiers = append(DefaultTemplateVerifiers, s)
	defaultVerifiersMu.Unlock()
	return nil
}

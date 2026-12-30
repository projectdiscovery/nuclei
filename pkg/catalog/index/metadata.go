package index

import (
	"os"
	"slices"
	"strings"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// ValidationMode records the syntax policy used to validate cached metadata.
type ValidationMode uint8

const (
	// ValidationUnknown indicates that parser validation has not been recorded.
	ValidationUnknown ValidationMode = iota
	// ValidationLax indicates successful validation with unknown fields allowed.
	ValidationLax
	// ValidationStrict indicates successful strict syntax validation.
	ValidationStrict
)

// Metadata contains lightweight metadata extracted from a template.
type Metadata struct {
	// ID is the unique identifier of the template.
	ID string `gob:"id"`

	// FilePath is the path to the template file.
	FilePath string `gob:"file_path"`

	// ModTime is the modification time of the template file.
	ModTime time.Time `gob:"mod_time"`

	// Size is the size of the template file in bytes. [Metadata.IsValid]
	// compares it with ModTime to catch most rewrites that keep the
	// modification time; a rewrite that also keeps the size still matches.
	Size int64 `gob:"size,omitempty"`

	// Name is the name of the template.
	Name string `gob:"name"`

	// Authors are the authors of the template.
	Authors []string `gob:"authors"`

	// Tags are the tags associated with the template.
	Tags []string `gob:"tags"`

	// Severity is the severity level of the template.
	Severity string `gob:"severity"`

	// ProtocolType is the primary protocol type of the template.
	ProtocolType string `gob:"protocol_type"`

	// Product is the lowercased info.metadata.product of the template.
	Product string `gob:"product,omitempty"`

	// AffectedVersions are the version constraints of info.metadata
	// affected-versions, such as "< 1.22.1" or ">= 2.0, < 2.3.4", for the
	// versions of Product the template applies to.
	AffectedVersions []string `gob:"affected_versions,omitempty"`

	// Verified indicates whether the template is verified.
	Verified bool `gob:"verified"`

	// TemplateVerifier is the verifier used for the template.
	TemplateVerifier string `gob:"verifier,omitempty"`

	// VerifierFingerprint identifies the public key that verified the template.
	VerifierFingerprint [32]byte `gob:"verifier_fingerprint,omitempty"`

	// ContentDigest binds the cached verification result to the content that
	// was verified.
	ContentDigest [32]byte `gob:"content_digest,omitempty"`

	// Validation records how the built-in parser validated this metadata's
	// source before it was cached.
	Validation ValidationMode `gob:"validation,omitempty"`

	// NOTE(dwisiswant0): Consider adding more fields here in the future to
	// enhance filtering caps w/o loading full templates, such as:
	// `has_{code,headless,file}` to indicate presence of protocol-based
	// requests, and/or classification fields (CVE, CWE, CVSS, EPSS), if needed.
	//
	// For maintainers: when adding new fields, don't forget to update the
	// Weigher logic in [NewIndex] to account for the new fields in cache weight
	// calculation, because it affects cache eviction behavior. Also, consider
	// the impact on existing cached data and whether a [IndexVersion] bump is
	// needed.
}

func (m *Metadata) clone() *Metadata {
	if m == nil {
		return nil
	}

	cloned := *m
	cloned.Authors = slices.Clone(m.Authors)
	cloned.Tags = slices.Clone(m.Tags)
	cloned.AffectedVersions = slices.Clone(m.AffectedVersions)

	return &cloned
}

// IsValidatedFor reports whether the cached validation satisfies the requested
// syntax policy.
func (m *Metadata) IsValidatedFor(strictSyntax bool) bool {
	switch m.Validation {
	case ValidationLax:
		return !strictSyntax
	case ValidationStrict:
		return true
	default:
		return false
	}
}

// NewMetadataFromTemplate creates a new metadata object from a template.
func NewMetadataFromTemplate(path string, tpl *templates.Template) *Metadata {
	return &Metadata{
		ID:       tpl.ID,
		FilePath: path,

		Name:     tpl.Info.Name,
		Authors:  tpl.Info.Authors.ToSlice(),
		Tags:     tpl.Info.Tags.ToSlice(),
		Severity: tpl.Info.SeverityHolder.Severity.String(),

		ProtocolType: tpl.Type().String(),
		Product:      templateProduct(tpl),

		AffectedVersions: templateAffectedVersions(tpl),

		Verified:            tpl.Verified,
		TemplateVerifier:    tpl.TemplateVerifier,
		VerifierFingerprint: tpl.VerifierFingerprint(),
		ContentDigest:       tpl.ContentDigest(),
	}
}

func templateProduct(tpl *templates.Template) string {
	product, _ := tpl.Info.Metadata["product"].(string)
	return strings.ToLower(strings.TrimSpace(product))
}

// templateAffectedVersions reads info.metadata.affected-versions, written as
// one constraint or a list of them. A malformed entry disables pruning, since
// keeping only the valid entries could exclude a version the dropped entry
// matched.
func templateAffectedVersions(tpl *templates.Template) []string {
	var values []any
	switch value := tpl.Info.Metadata["affected-versions"].(type) {
	case string:
		values = []any{value}
	case []any:
		values = value
	case []string:
		for _, constraint := range value {
			values = append(values, constraint)
		}
	default:
		return nil
	}
	var constraints []string
	for _, value := range values {
		constraint, ok := value.(string)
		if !ok {
			return nil
		}
		constraint = strings.TrimSpace(constraint)
		if constraint == "" {
			return nil
		}
		constraints = append(constraints, constraint)
	}
	return constraints
}

// IsValid reports whether the file still has the cached size and modification
// time.
func (m *Metadata) IsValid() bool {
	info, err := os.Stat(m.FilePath)
	if err != nil {
		return false
	}

	return m.Size == info.Size() && m.ModTime.Equal(info.ModTime())
}

// MatchesSeverity checks if the metadata matches the given severity.
func (m *Metadata) MatchesSeverity(sev severity.Severity) bool {
	return m.Severity == sev.String()
}

// MatchesProtocol checks if the metadata matches the given protocol type.
func (m *Metadata) MatchesProtocol(protocolType types.ProtocolType) bool {
	return m.ProtocolType == protocolType.String()
}

// HasTag checks if the metadata contains the given tag.
func (m *Metadata) HasTag(tag string) bool {
	return slices.Contains(m.Tags, tag)
}

// HasAuthor checks if the metadata contains the given author.
func (m *Metadata) HasAuthor(author string) bool {
	return slices.Contains(m.Authors, author)
}
